"""A small, calibrated logistic model that says how likely a finding is to rest on attacker activity.

It ranks and explains. It never adds, removes or changes the severity of a
finding, and the verdict does not read it. Its inputs are behaviour that a
careful attacker can't easily hide (an address the user never used, how
surprising the session is to the tenant's own profiles), never the name of a
detection, so it can't simply memorise the rule pack.

The coefficients live in ``risk_model.json`` next to this file, with the hash
of the data they were fitted on; ``responder/tools/train_risk.py`` rebuilds
them and docs/model-card.md describes them.
"""

from __future__ import annotations

import json
import math
from functools import lru_cache
from importlib import resources
from typing import Any

BASE = (
    "high", "medium", "after_access", "unfamiliar_address", "hosting_network", "session_bits", "other_high",
    "scripted_client",
)
# Pairs that matter together: a high finding from an address the user never used is far stronger than either.
DERIVED = ("high_unfamiliar", "high_session", "other_high_unfamiliar")
FEATURES = BASE + DERIVED
WHY = {
    "high": "high severity",
    "medium": "medium severity",
    "after_access": "an action after sign-in",
    "unfamiliar_address": "from an address the user never used",
    "hosting_network": "from a hosting or VPN network",
    "session_bits": "a session the tenant's profiles find unusual",
    "other_high": "other high-severity findings on the account",
    "scripted_client": "a scripted client",
    "high_unfamiliar": "high severity from an address the user never used",
    "high_session": "high severity in an unusual session",
    "other_high_unfamiliar": "more high findings, from an address the user never used",
}


def derived(x: dict[str, float]) -> dict[str, float]:
    return {
        "high_unfamiliar": x["high"] * x["unfamiliar_address"],
        "high_session": x["high"] * x["session_bits"],
        "other_high_unfamiliar": x["other_high"] * x["unfamiliar_address"],
    }
POST_PHASES = {"persistence", "collection", "exfiltration", "impact", "defense_evasion", "privilege_escalation",
               "lateral_movement", "credential_access", "execution"}


def vector(finding, baseline, enricher, learner, high_by_user: dict[str | None, int], events_by_id) -> dict[str, float]:
    """The model's inputs for one finding (a detections.Finding)."""
    from casezero.baseline import is_scripted

    ip = finding.ips[0] if finding.ips else None
    info = enricher.info(ip) if ip else None
    unfamiliar = bool(ip) and not (baseline.familiar_source(finding.user, ip, finding.timestamp)
                                   or baseline.routine(finding.user, ip))
    cited = [events_by_id[i] for i in finding.evidence if i in events_by_id]
    others = high_by_user.get(finding.user, 0) - (finding.severity == "high")
    x = {
        "high": float(finding.severity == "high"),
        "medium": float(finding.severity == "medium"),
        "after_access": float(finding.phase in POST_PHASES),
        "unfamiliar_address": float(unfamiliar),
        "hosting_network": float(bool(info and info.hosting)),
        # Bits, scaled and capped so one very odd session can't dominate.
        "session_bits": min(learner.event_surprise(finding.evidence), 30.0) / 10.0,
        "other_high": float(min(max(others, 0), 3)),
        "scripted_client": float(any(is_scripted(e.user_agent) for e in cited)),
    }
    return {**x, **derived(x)}


@lru_cache(maxsize=1)
def model() -> dict[str, Any]:
    text = resources.files("casezero").joinpath("risk_model.json").read_text(encoding="utf-8")
    return json.loads(text)


def probability(x: dict[str, float], weights: dict[str, float] | None = None) -> tuple[float, list[str]]:
    """Calibrated probability that the finding rests on attacker records, and the inputs that raised it most."""
    weights = weights or model()["weights"]
    contributions = {name: weights.get(name, 0.0) * x[name] for name in FEATURES}
    z = weights["bias"] + sum(contributions.values())
    p = 1.0 / (1.0 + math.exp(-max(min(z, 40.0), -40.0)))
    reasons = [WHY[name] for name, value in sorted(contributions.items(), key=lambda kv: -kv[1]) if value > 0.25][:3]
    return p, reasons


def score(findings, baseline, enricher, learner, events_by_id) -> list[dict[str, Any]]:
    """Confidence for each finding, in order, with the inputs that produced it."""
    high_by_user: dict[str | None, int] = {}
    for finding in findings:
        if finding.severity == "high":
            high_by_user[finding.user] = high_by_user.get(finding.user, 0) + 1
    out = []
    for finding in findings:
        x = vector(finding, baseline, enricher, learner, high_by_user, events_by_id)
        p, reasons = probability(x)
        out.append({"value": round(p, 3), "because": reasons, "inputs": {k: round(x[k], 3) for k in BASE}})
    return out


def expected_calibration_error(pairs: list[tuple[float, bool]], bins: int = 10) -> float | None:
    """Weighted mean gap between stated confidence and how often it was right, over equal-width bins."""
    if not pairs:
        return None
    buckets: list[list[tuple[float, bool]]] = [[] for _ in range(bins)]
    for p, label in pairs:
        buckets[min(int(p * bins), bins - 1)].append((p, label))
    total = len(pairs)
    return sum(len(b) / total * abs(sum(p for p, _ in b) / len(b) - sum(l for _, l in b) / len(b)) for b in buckets if b)
