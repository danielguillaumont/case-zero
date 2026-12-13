"""MISP, TheHive and DFIR-IRIS hand-off files: valid shapes, stable IDs, nothing internal marked for blocking."""
import json

import pytest

from casezero.handoff import iris_case, misp_event, thehive_alert
from casezero.ingest import ingest
from casezero.synth import generate
from casezero.triage import analyze, load_overrides


@pytest.fixture(scope="module")
def case(tmp_path_factory):
    root = tmp_path_factory.mktemp("handoff")
    generate("aitm", 4, root)
    return analyze(ingest(root / "evidence"), overrides=load_overrides(root / "ground_truth.json"))


def test_misp_event_shape_and_stable_ids(case):
    event = misp_event(case)["Event"]
    assert event["info"].startswith("Business email compromise") and len(event["date"]) == 10
    assert event["distribution"] == "0" and event["published"] is False
    kinds = {a["type"] for a in event["Attribute"]}
    assert "ip-src" in kinds and kinds <= {"ip-src", "email-src", "email-dst", "url", "domain", "user-agent", "text"}
    assert misp_event(case) == misp_event(case)
    assert len({a["uuid"] for a in event["Attribute"]}) == len(event["Attribute"])


def test_tenant_addresses_are_never_marked_for_blocking(case):
    domain = case["scope"]["tenant_domains"][0]
    fake = {**case, "clicks": [{"url": "https://x.example/p", "host": "x.example", "visited": "2026-11-11T02:00:00Z",
                                "user": "a@" + domain,
                                "email": {"known_sender": False, "sender": "boss@" + domain, "subject": "s",
                                          "received": "2026-11-11T01:00:00Z"}}]}
    attrs = {a["value"]: a for a in misp_event(fake)["Event"]["Attribute"]}
    assert attrs["boss@" + domain]["to_ids"] is False
    assert attrs["https://x.example/p"]["to_ids"] is True


def test_thehive_alert_shape(case):
    alert = thehive_alert(case)
    assert set(alert) >= {"type", "source", "sourceRef", "title", "description", "severity", "date", "observables"}
    assert alert["severity"] == 3 and isinstance(alert["date"], int)
    assert all(o["dataType"] in ("ip", "url", "domain", "mail", "user-agent", "other") for o in alert["observables"])


def test_iris_case_shape(case):
    body = iris_case(case)
    assert body["case"]["case_soc_id"] == case["case_sha256"][:16]
    assert body["timeline"] and all(e["event_tz"] == "+00:00" and "Z" not in e["event_date"] for e in body["timeline"])
    assert all(i["ioc_type"] for i in body["iocs"])
    cited = {i for f in case["findings"] for i in f["evidence"]}
    assert all(set(json.loads(e["event_raw"])) <= cited for e in body["timeline"])


def test_hostile_values_stay_data(case):
    hostile = {**case, "verdict_text": '<script>alert(1)</script>"}'}
    text = json.dumps(thehive_alert(hostile))
    assert json.loads(text)["title"].endswith('<script>alert(1)</script>"}')
