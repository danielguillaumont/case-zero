"""Grade the detection pack against labelled synthetic incidents.

``evaluate`` generates each scenario on the given seeds, triages it, and
scores the result against the ground truth:

* per scenario: how often the real victim is caught (confirmed or likely),
  how often it is confirmed, how many innocent accounts are flagged, and the
  share of the attacker's records that some finding cites;
* per detection: how many medium-or-higher findings it raised and how many of
  them rest on at least one attacker record (precision).

Run it on held-out seeds with ``randomize=True`` so the score reflects the
behaviour, not the fixed values the tests use.
"""

from __future__ import annotations

import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any

from casezero.synth.tenant import CLEAN_SCENARIOS, SCENARIOS, V7_SCENARIOS, generate
from casezero.enrich import Enricher, load_overrides
from casezero.ingest import ingest
from casezero.learn import Learner
from casezero.risk import expected_calibration_error
from casezero.triage import analyze

SERIOUS = {"medium", "high"}
CAUGHT = {"confirmed", "likely"}


def _record_ids(case: dict[str, Any], event_ids: list[str]) -> set[str]:
    return {case["evidence"][i]["provenance"]["record_id"] for i in event_ids if i in case["evidence"]}


def grade(truth: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Score one triaged case against its ground truth."""
    malicious = {i for ids in truth["malicious_record_ids"].values() for i in ids}
    victims = set()
    if truth["victim"]:
        victims = {truth["victim"]} | {v["user"] for v in (truth["attack"] or {}).get("additional_victims", [])}
    verdicts = {a["user"]: a["verdict"] for a in case["accounts"]}
    findings = []
    for finding in case["findings"]:
        if finding["severity"] not in SERIOUS:
            continue
        hit = bool(_record_ids(case, finding["evidence"]) & malicious)
        findings.append({"detection": finding["detection"], "true_positive": hit})
    cited = _record_ids(case, [i for f in case["findings"] if f["severity"] in SERIOUS for i in f["evidence"]])
    attack = truth["attack"] or {}
    true_ips = set(attack.get("attacker_ips", [])) | {ip for v in attack.get("additional_victims", []) for ip in v["attacker_ips"]}
    found_ips = set(case.get("blast_radius", {}).get("indicators", {}).get("ips", []))
    fake = (attack.get("lookalike") or {}).get("domain")
    lure = (truth.get("web") or {}).get("lure") or {}
    clicks = {(c["user"], lure["host"]) for c in lure.get("clicks", [])}
    return {
        "clicks_expected": len(clicks),
        "clicks_found": len(clicks & {(c["user"], c["host"]) for c in case.get("clicks") or []}),
        "lookalike_expected": bool(fake),
        "lookalike_found": bool(fake) and fake in {l["domain"] for l in case.get("money", {}).get("lookalikes", [])},
        "attacker_ips": len(true_ips),
        "attacker_ips_found": len(true_ips & found_ips),
        "victims": {v: verdicts.get(v, "no_evidence") for v in sorted(victims)},
        "false_accounts": sorted(u for u, v in verdicts.items() if u not in victims and v in CAUGHT),
        "record_recall": len(cited & malicious) / len(malicious) if malicious else None,
        "findings": findings,
    }


def evaluate(seeds: list[int], scenarios: tuple[str, ...] = SCENARIOS, randomize: bool = True,
             workdir: Path | None = None, noise: bool = False, evasive: bool = False) -> dict[str, Any]:
    if evasive:
        # The evasive rewrite works on the Microsoft 365 and Okta generator; Google Workspace has its own.
        scenarios = tuple(s for s in scenarios if s not in V7_SCENARIOS)
    by_scenario: dict[str, dict[str, Any]] = {}
    detections: dict[str, dict[str, int]] = defaultdict(lambda: {"fired": 0, "true_positive": 0, "cases": 0})
    misses: list[dict[str, Any]] = []
    lookalike = {"expected": 0, "found": 0}
    phish = {"expected": 0, "found": 0}
    calibration: list[tuple[float, bool]] = []
    leads = {"leads": 0, "on_attacker": 0, "blind": 0, "blind_on_attacker": 0, "blind_victims": 0, "victims": 0}
    with tempfile.TemporaryDirectory(dir=workdir) as scratch:
        for scenario in scenarios:
            row = {"cases": 0, "caught": 0, "confirmed": 0, "victims": 0, "false_accounts": 0, "recall_sum": 0.0,
                   "ips": 0, "ips_found": 0}
            for seed in seeds:
                out = Path(scratch) / f"{scenario}-{seed}"
                truth = generate(scenario, seed, out, randomize=randomize, message_trace=True, snapshot=True, web=True,
                                 noise=noise, evasive=evasive)
                ingested = ingest(out / "evidence")
                overrides = load_overrides(out / "ground_truth.json")
                case = analyze(ingested, overrides=overrides)
                result = grade(truth, case)
                malicious = {i for ids in truth["malicious_record_ids"].values() for i in ids}
                for finding in case["findings"]:
                    calibration.append((finding["confidence"]["value"],
                                        bool(_record_ids(case, finding["evidence"]) & malicious)))
                for lead in case["leads"]:
                    leads["leads"] += 1
                    leads["on_attacker"] += bool(_record_ids(case, lead["evidence"]) & malicious)
                # The backstop test: what would the learned profiles find with no rule at all?
                by_id = {event.event_id: event for event in ingested.events}
                blind = Learner(ingested.events, Enricher(ingested.events, overrides=overrides)).leads(set(), set())
                hits = [any(by_id[i].provenance.record_id in malicious for i in lead["evidence"]) for lead in blind]
                leads["blind"] += len(hits)
                leads["blind_on_attacker"] += sum(hits)
                if truth["victim"] and scenario not in CLEAN_SCENARIOS:
                    leads["victims"] += 1
                    leads["blind_victims"] += any(hits)
                row["cases"] += 1
                row["victims"] += len(result["victims"])
                row["caught"] += sum(v in CAUGHT for v in result["victims"].values())
                row["confirmed"] += sum(v == "confirmed" for v in result["victims"].values())
                row["false_accounts"] += len(result["false_accounts"])
                row["recall_sum"] += result["record_recall"] or 0.0
                row["ips"] += result["attacker_ips"]
                row["ips_found"] += result["attacker_ips_found"]
                lookalike["expected"] += result["lookalike_expected"]
                lookalike["found"] += result["lookalike_found"]
                phish["expected"] += result["clicks_expected"]
                phish["found"] += result["clicks_found"]
                for user, verdict in result["victims"].items():
                    if verdict not in CAUGHT:
                        misses.append({"scenario": scenario, "seed": seed, "user": user, "verdict": verdict,
                                       "variant": (truth["attack"] or {}).get("variant")})
                seen = set()
                for finding in result["findings"]:
                    stats = detections[finding["detection"]]
                    stats["fired"] += 1
                    stats["true_positive"] += finding["true_positive"]
                    if finding["detection"] not in seen:
                        stats["cases"] += 1
                        seen.add(finding["detection"])
            attack_cases = row["cases"] if scenario not in CLEAN_SCENARIOS else 0
            by_scenario[scenario] = {
                "cases": row["cases"],
                "detection_rate": row["caught"] / row["victims"] if row["victims"] else None,
                "confirmed_rate": row["confirmed"] / row["victims"] if row["victims"] else None,
                "false_accounts": row["false_accounts"],
                "record_recall": row["recall_sum"] / attack_cases if attack_cases else None,
                "indicator_recall": row["ips_found"] / row["ips"] if row["ips"] else None,
            }
            shutil_rmtree(scratch)
    table = {}
    for name, stats in sorted(detections.items()):
        table[name] = {**stats, "precision": stats["true_positive"] / stats["fired"] if stats["fired"] else None}
    attack = [s for name, s in by_scenario.items() if name not in CLEAN_SCENARIOS]
    victims = sum(1 for _ in attack)
    return {
        "seeds": seeds,
        "randomized": randomize,
        "noise": noise,
        "evasive": evasive,
        "scenarios": by_scenario,
        "detections": table,
        "misses": misses,
        "lookalikes": lookalike,
        "learning": {
            "calibration_error": expected_calibration_error(calibration),
            "findings_scored": len(calibration),
            "leads": leads["leads"],
            "lead_precision": leads["on_attacker"] / leads["leads"] if leads["leads"] else None,
            "blind_leads": leads["blind"],
            "blind_lead_precision": leads["blind_on_attacker"] / leads["blind"] if leads["blind"] else None,
            "blind_victims_reached": leads["blind_victims"] / leads["victims"] if leads["victims"] else None,
        },
        "clicks": phish,
        "summary": {
            "detection_rate": sum(s["detection_rate"] for s in attack) / victims if victims else None,
            "false_accounts": sum(s["false_accounts"] for s in by_scenario.values()),
            "indicator_recall": (sum(s["indicator_recall"] for s in attack if s["indicator_recall"] is not None)
                                 / max(1, sum(s["indicator_recall"] is not None for s in attack))),
            "precision": (sum(d["true_positive"] for d in table.values()) / sum(d["fired"] for d in table.values())
                          if table else None),
        },
    }


def shutil_rmtree(folder: str) -> None:
    """Free each scenario's cases as soon as they are graded; the scratch folder itself stays."""
    import shutil

    for child in Path(folder).iterdir():
        shutil.rmtree(child, ignore_errors=True)


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def markdown(result: dict[str, Any]) -> str:
    seeds = result["seeds"]
    span = f"{seeds[0]}-{seeds[-1]}" if seeds == list(range(seeds[0], seeds[-1] + 1)) else ", ".join(map(str, seeds))
    lines = [
        f"Seeds {span} ({len(seeds)} per scenario), "
        + ("attacker infrastructure, tooling, timing and naming redrawn per seed." if result["randomized"]
           else "fixed attacker values.")
        + (" Noisy tenants: carrier IP churn, a privacy VPN user, an executive abroad, a shared mailbox, a scripted "
           "scan-to-email account and a helpdesk reset (Microsoft 365 and Okta scenarios)." if result.get("noise") else "")
        + (" Evasive attacker: residential proxies in the victim's country, the victim's own browser, plausible "
           "inbox rule names and business-hours timing (Microsoft 365 and Okta scenarios)." if result.get("evasive") else ""),
        "",
        "| Scenario | Cases | Victim caught | Victim confirmed | Innocent accounts flagged | Attacker records cited "
        "| Attacker IPs found |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for name, s in result["scenarios"].items():
        lines.append(f"| `{name}` | {s['cases']} | {_pct(s['detection_rate'])} | {_pct(s['confirmed_rate'])} | "
                     f"{s['false_accounts']} | {_pct(s['record_recall'])} | {_pct(s['indicator_recall'])} |")
    lines += ["", "| Detection | Findings (medium+) | On attacker records | Precision | Cases it fired in |",
              "|---|---:|---:|---:|---:|"]
    for name, d in result["detections"].items():
        lines.append(f"| `{name}` | {d['fired']} | {d['true_positive']} | {_pct(d['precision'])} | {d['cases']} |")
    s = result["summary"]
    lines += ["", f"Overall: victims caught {_pct(s['detection_rate'])}, finding precision {_pct(s['precision'])}, "
                  f"attacker IPs found {_pct(s['indicator_recall'])}, "
                  f"{s['false_accounts']} innocent account(s) flagged."]
    found = result.get("lookalikes") or {}
    if found.get("expected"):
        lines += ["", f"Lookalike domains found in the money trail: {found['found']} of {found['expected']}."]
    clicks = result.get("clicks") or {}
    if clicks.get("expected"):
        lines += ["", f"Phishing clicks traced from browser and proxy logs: {clicks['found']} of {clicks['expected']}."]
    learning = result.get("learning") or {}
    if learning.get("findings_scored"):
        pct = lambda v: "n/a" if v is None else f"{v:.1%}"
        lines += ["", f"Finding confidence: calibration error {pct(learning['calibration_error'])} over "
                      f"{learning['findings_scored']} findings.",
                  "", f"Leads (unusual sessions no rule cited): {learning['leads']}, {pct(learning['lead_precision'])} "
                      f"on attacker activity.",
                  "", f"With every rule switched off, the learned profiles alone raise {learning['blind_leads']} leads, "
                      f"{pct(learning['blind_lead_precision'])} on attacker activity, reaching "
                      f"{pct(learning['blind_victims_reached'])} of victims."]
    if result["misses"]:
        lines += ["", "Missed victims:"]
        lines += [f"- `{m['scenario']}` seed {m['seed']}: {m['user']} ({m['verdict']})" for m in result["misses"]]
    return "\n".join(lines) + "\n"
