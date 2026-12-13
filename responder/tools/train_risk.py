"""Fit the finding-confidence model on synthetic cases and write src/casezero/risk_model.json.

    python tools/train_risk.py --seeds 1-60

Training seeds never overlap the held-out scoreboard seeds (1001 and up, 2001 and up). A third of the
Microsoft 365 and Okta cases are noisy tenants and a third
are the evasive attacker, so the model doesn't learn that attackers
are sloppy. The label is whether the finding cites at least one attacker record. Plain logistic regression
with a small L2 penalty, fitted by gradient descent: eight weights and a bias, readable in the JSON.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
import tempfile
from pathlib import Path

from casezero.risk import FEATURES, derived, expected_calibration_error, probability
from casezero.synth.tenant import CLEAN_SCENARIOS, SCENARIOS, V7_SCENARIOS, generate
from casezero.triage import TriageInput, run

OUT = Path(__file__).resolve().parents[1] / "src" / "casezero" / "risk_model.json"


def samples(seeds: list[int]) -> list[tuple[dict[str, float], bool]]:
    rows = []
    scenarios = list(SCENARIOS)
    with tempfile.TemporaryDirectory() as scratch:
        for seed in seeds:
            for index, scenario in enumerate(scenarios):
                # 0 standard, 1 noisy, 2 evasive; Google Workspace has its own generator and is always standard.
                kind = 0 if scenario in V7_SCENARIOS else (seed + index) % 3
                out = Path(scratch) / f"{scenario}-{seed}"
                truth = generate(scenario, seed, out, randomize=True, message_trace=True, snapshot=True, web=True,
                                 noise=kind == 1, evasive=kind == 2)
                case = run(TriageInput(out / "evidence", ip_context=out / "ground_truth.json"))
                malicious = {i for ids in truth["malicious_record_ids"].values() for i in ids}
                for finding in case["findings"]:
                    records = {case["evidence"][i]["provenance"]["record_id"] for i in finding["evidence"]
                               if i in case["evidence"]}
                    rows.append((finding["confidence"]["inputs"], bool(records & malicious)))
            print(f"seed {seed}: {len(rows)} findings so far", file=sys.stderr)
    return rows


def fit(rows: list[tuple[dict[str, float], bool]], l2: float = 0.01, steps: int = 4000, rate: float = 0.5) -> dict[str, float]:
    names = ("bias", *FEATURES)
    w = {name: 0.0 for name in names}
    n = len(rows)
    for _ in range(steps):
        grad = {name: 0.0 for name in names}
        for x, y in rows:
            z = w["bias"] + sum(w[k] * x[k] for k in FEATURES)
            p = 1.0 / (1.0 + math.exp(-max(min(z, 40.0), -40.0)))
            err = p - float(y)
            grad["bias"] += err
            for k in FEATURES:
                grad[k] += err * x[k]
        for name in names:
            penalty = l2 * w[name] if name != "bias" else 0.0
            w[name] -= rate * (grad[name] / n + penalty)
    return {name: round(value, 4) for name, value in w.items()}


def _range(text: str) -> list[int]:
    start, _, end = text.partition("-")
    return list(range(int(start), int(end or start) + 1))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seeds", default="1-60")
    parser.add_argument("--out", default=str(OUT))
    parser.add_argument("--cache", help="Reuse or save the training rows in this JSON file.")
    args = parser.parse_args(argv)
    seeds = _range(args.seeds)
    if any(s >= 1001 for s in seeds):
        print("error: training seeds must stay below the held-out range (1001 and up)", file=sys.stderr)
        return 2
    cache = Path(args.cache) if args.cache else None
    if cache and cache.exists():
        rows = [(x, y) for x, y in json.loads(cache.read_text(encoding="utf-8"))]
    else:
        rows = samples(seeds)
        if cache:
            cache.write_text(json.dumps(rows), encoding="utf-8")
    rows = [({**x, **derived(x)}, y) for x, y in rows]
    weights = fit(rows)
    digest = hashlib.sha256(json.dumps(sorted((json.dumps(x, sort_keys=True), y) for x, y in rows)).encode()).hexdigest()
    pairs = [(probability(x, weights)[0], y) for x, y in rows]
    model = {
        "format": 1,
        "weights": weights,
        "training": {
            "seeds": args.seeds,
            "findings": len(rows),
            "attacker_share": round(sum(y for _, y in rows) / len(rows), 4),
            "data_sha256": digest,
            "calibration_error": round(expected_calibration_error(pairs), 4),
            "method": "logistic regression, L2 0.01, 4000 gradient steps",
        },
    }
    Path(args.out).write_text(json.dumps(model, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(model, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
