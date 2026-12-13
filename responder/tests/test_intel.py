"""Shared attacker infrastructure: export without victim data, match in the next case, share across a watch."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from casezero.cli import main
from casezero.intel import Feed, export_rows, load, to_csv
from casezero.synth import generate
from casezero.watch import load as load_watch, run_once


def _triage(tmp_path: Path, scenario: str, seed: int, name: str, *extra: str) -> dict:
    generate(scenario, seed, tmp_path / name, message_trace=True, snapshot=True, web=True)
    out = tmp_path / name / "rep"
    assert main(["triage", str(tmp_path / name / "evidence"), "--ip-context", str(tmp_path / name / "ground_truth.json"),
                 "--out", str(out), *extra]) in (0, 1)
    return json.loads((out / "case.json").read_text(encoding="utf-8"))


def test_export_has_infrastructure_and_no_victim_data(tmp_path: Path) -> None:
    case = _triage(tmp_path, "aitm", 21, "a")
    rows = export_rows(case, "acme")
    kinds = {r["type"] for r in rows}
    assert {"ip", "host", "url", "sender"} <= kinds
    text = to_csv(rows)
    for account in case["accounts"]:
        assert account["user"] not in text
    assert all(r["case"] == "acme" for r in rows)
    assert export_rows(_triage(tmp_path, "clean", 21, "b"), "x") == []


def test_feed_flags_the_same_crew_at_the_next_tenant(tmp_path: Path) -> None:
    first = _triage(tmp_path, "aitm", 22, "a")
    assert main(["intel", "export", str(tmp_path / "a" / "rep"), "--out", str(tmp_path / "feed.csv"), "--label", "acme"]) == 0
    second = _triage(tmp_path, "aitm", 22, "b", "--intel", str(tmp_path / "feed.csv"))
    hits = [f for f in second["findings"] if f["detection"] == "intel.known_infrastructure"]
    assert hits and {f["facts"]["source_case"] for f in hits} == {"acme"}
    assert {f["facts"]["kind"] for f in hits} >= {"ip", "host"}
    assert second["intel"] == {"files": ["feed.csv"], "indicators": len(load([tmp_path / "feed.csv"]))}
    assert first.get("intel") is None


def test_formula_cells_are_neutralised_and_bad_feeds_refused(tmp_path: Path) -> None:
    text = to_csv([{"type": "sender", "value": "=cmd@x.example", "context": "c", "first_seen": "", "case": "a"}])
    assert "'=cmd@x.example" in text
    (tmp_path / "f.csv").write_text(text, encoding="utf-8")
    assert load([tmp_path / "f.csv"]).get("sender", "=cmd@x.example")
    (tmp_path / "bad.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    try:
        load([tmp_path / "bad.csv"])
    except ValueError as exc:
        assert "type" in str(exc)
    else:
        raise AssertionError("a feed without type/value columns must be refused")
    feed = Feed()
    feed.add("ip", "not-an-ip", "", "", "a", "f")
    assert len(feed) == 0


def test_watch_shares_infrastructure_across_tenants(tmp_path: Path) -> None:
    for name, seed in (("acme", 23), ("beta", 23)):
        generate("aitm", seed, tmp_path / "gen" / name, message_trace=True, snapshot=True)
        shutil.copytree(tmp_path / "gen" / name / "evidence", tmp_path / "drops" / name / "one")
    watch = tmp_path / "watch.json"
    watch.write_text(json.dumps({"state": "s", "tenants": [{"name": "acme", "evidence": "drops/acme"},
                                                           {"name": "beta", "evidence": "drops/beta"}]}), encoding="utf-8")
    run_once(load_watch(watch), stamp="20261113T080000Z")
    beta = json.loads((tmp_path / "s" / "beta" / "cases" / "20261113T080000Z" / "case.json").read_text(encoding="utf-8"))
    sources = {f["facts"]["source_case"] for f in beta["findings"] if f["detection"] == "intel.known_infrastructure"}
    assert sources == {"acme"}
    acme = json.loads((tmp_path / "s" / "acme" / "cases" / "20261113T080000Z" / "case.json").read_text(encoding="utf-8"))
    assert acme.get("intel") is None  # the first tenant had nothing to learn from yet
    # Second pass: acme now learns from beta, so its intel changed and it is re-triaged, not skipped.
    second = run_once(load_watch(watch), stamp="20261113T090000Z")
    assert {r["tenant"]: r["result"] for r in second["tenants"]}["acme"] != "unchanged"
