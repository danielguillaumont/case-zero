"""Allowlist tuning, the IP label fix and the case.json schema."""

import json
from pathlib import Path

import pytest

from casezero.allowlist import load, parse
from casezero.enrich import IpInfo
from casezero.report import render
from casezero.synth import generate
from casezero.triage import TriageInput, run

SCHEMA = Path(__file__).resolve().parents[2] / "docs" / "schema" / "case.schema.json"
ATTACK_IP = "192.0.2.10"  # the aitm scenario's attacker infrastructure


def _aitm(tmp_path: Path, allow_text: str | None = None, seed: int = 7):
    out = tmp_path / "case"
    truth = generate("aitm", seed, out)
    allow = None
    if allow_text is not None:
        allow = tmp_path / "allow.toml"
        allow.write_text(allow_text, encoding="utf-8")
    case = run(TriageInput(out / "evidence", ip_context=out / "ground_truth.json", allowlist=allow))
    return truth, case


def test_network_rule_moves_findings_to_suppressed_and_keeps_their_evidence(tmp_path):
    _, baseline = _aitm(tmp_path / "a")
    _, tuned = _aitm(tmp_path / "b", f'[[network]]\nreason = "Lab test range"\ncidrs = ["{ATTACK_IP}/32"]\n')

    assert baseline["verdict"] == "confirmed"
    assert tuned["suppressed"], "findings from the allowed network should be suppressed"
    assert all(s["suppressed_by"] == "network-1" and s["reason"] == "Lab test range" for s in tuned["suppressed"])
    assert not any(ATTACK_IP in f["ips"] and set(f["ips"]) <= {ATTACK_IP} for f in tuned["findings"])
    assert len(tuned["findings"]) + len(tuned["suppressed"]) == len(baseline["findings"])
    for item in tuned["suppressed"]:
        assert all(event_id in tuned["evidence"] for event_id in item["evidence"])
    assert tuned["allowlist"]["rules"][0]["kind"] == "network"
    assert tuned["case_sha256"] != baseline["case_sha256"]

    html = render(tuned)
    assert "Suppressed by the allowlist" in html and "Lab test range" in html


def test_rule_limited_to_other_users_or_detections_does_not_match(tmp_path):
    text = (f'[[network]]\nreason = "Someone else"\ncidrs = ["{ATTACK_IP}/32"]\nusers = ["nobody@example.com"]\n'
            f'[[network]]\nreason = "Wrong check"\ncidrs = ["{ATTACK_IP}/32"]\ndetections = ["signin.legacy_auth"]\n')
    _, case = _aitm(tmp_path, text)
    assert case["suppressed"] == []
    assert case["verdict"] == "confirmed"


def test_travel_rule_needs_the_right_window_and_country(tmp_path):
    truth, base = _aitm(tmp_path / "base")
    victim = base["accounts"][0]["user"]
    country = base["ip_context"][ATTACK_IP]["country"]
    day = base["accounts"][0]["first_attacker_activity"][:10]

    _, wrong_window = _aitm(tmp_path / "w", f'[[travel]]\nreason = "Trip"\nusers = ["{victim}"]\n'
                                            f'countries = ["{country}"]\nfrom = 2020-01-01\nto = 2020-01-05\n')
    assert wrong_window["suppressed"] == []

    _, right = _aitm(tmp_path / "r", f'[[travel]]\nreason = "Trip"\nusers = ["{victim}"]\n'
                                     f'countries = ["{country}"]\nfrom = {day}\nto = {day}\n')
    assert right["suppressed"]
    assert all(s["user"] == victim for s in right["suppressed"])


def test_automation_rule_by_user(tmp_path):
    _, base = _aitm(tmp_path / "base")
    victim = base["accounts"][0]["user"]
    _, case = _aitm(tmp_path / "t", f'[[automation]]\nreason = "Service account"\nusers = ["{victim}"]\n')
    assert case["suppressed"] and all(s["user"] == victim for s in case["suppressed"])
    assert all(f["user"] != victim for f in case["findings"])


@pytest.mark.parametrize("text, message", [
    ('[[network]]\ncidrs = ["10.0.0.0/8"]\n', "reason"),
    ('[[network]]\nreason = "x"\n', "cidrs"),
    ('[[network]]\nreason = "x"\ncidrs = ["0.0.0.0/0"]\n', "every address"),
    ('[[network]]\nreason = "x"\ncidrs = ["not-a-net"]\n', "not a valid network"),
    ('[[network]]\nreason = "x"\nasns = ["AS1"]\n', "AS numbers"),
    ('[[travel]]\nreason = "x"\ncountries = ["FR"]\nfrom = 2026-01-01\nto = 2026-01-02\n', "users"),
    ('[[travel]]\nreason = "x"\nusers = ["a@b.c"]\ncountries = ["FR"]\nfrom = 2026-02-01\nto = 2026-01-02\n', "before"),
    ('[[automation]]\nreason = "x"\n', "users' or 'app_ids"),
    ('[[network]]\nreason = "x"\ncidrs = ["10.0.0.0/8"]\ncolour = "red"\n', "unknown key"),
    ('[vpn]\nreason = "x"\n', "unknown section"),
    ('[network]\nreason = "x"\n', "[[network]]"),
])
def test_bad_allowlists_fail_loudly(tmp_path, text, message):
    path = tmp_path / "allow.toml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match=message.replace("[", r"\[").replace("]", r"\]")):
        load(path)


def test_rules_are_numbered_per_kind():
    rules = parse({"network": [{"reason": "a", "asns": [1]}, {"reason": "b", "asns": [2]}],
                   "automation": [{"reason": "c", "app_ids": ["X"]}]})
    assert [r.id for r in rules] == ["network-1", "network-2", "automation-1"]
    assert rules[2].app_ids == frozenset({"x"})


def test_ip_label_without_network_name():
    assert IpInfo(ip="192.0.2.1", asn=64510, country="NL").label() == "192.0.2.1, AS64510, NL"
    assert IpInfo(ip="192.0.2.1", asn=64510, org="Example", country="NL", hosting=True).label() == \
        "192.0.2.1, Example (AS64510), NL, hosting/VPN"
    assert IpInfo(ip="192.0.2.1", org="Example").label() == "192.0.2.1, Example"


# ---------------------------------------------------------------- schema

def _check(value, schema, root, path="$"):
    """A small JSON Schema subset validator (type, enum, required, properties, items, $ref, allOf)."""
    if "$ref" in schema:
        name = schema["$ref"].rsplit("/", 1)[-1]
        return _check(value, root["$defs"][name], root, path)
    for sub in schema.get("allOf", []):
        _check(value, sub, root, path)
    types = schema.get("type")
    if types:
        types = types if isinstance(types, list) else [types]
        py = {"object": dict, "array": list, "string": str, "integer": int, "number": (int, float), "null": type(None), "boolean": bool}
        assert any(isinstance(value, py[t]) and not (t in ("integer", "number") and isinstance(value, bool)) for t in types), \
            f"{path}: expected {types}, got {type(value).__name__}"
    if "enum" in schema:
        assert value in schema["enum"], f"{path}: {value!r} not in {schema['enum']}"
    if isinstance(value, dict):
        for key in schema.get("required", []):
            assert key in value, f"{path}: missing {key}"
        for key, sub in schema.get("properties", {}).items():
            if key in value:
                _check(value[key], sub, root, f"{path}.{key}")
        extra = schema.get("additionalProperties")
        if isinstance(extra, dict):
            for key, item in value.items():
                if key not in schema.get("properties", {}):
                    _check(item, extra, root, f"{path}.{key}")
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            _check(item, schema["items"], root, f"{path}[{index}]")


@pytest.mark.parametrize("allow", [None, '[[network]]\nreason = "Lab"\ncidrs = ["192.0.2.10/32"]\n'])
def test_case_json_matches_the_published_schema(tmp_path, allow):
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    _, case = _aitm(tmp_path, allow)
    case = json.loads(json.dumps(case))  # exactly what case.json holds
    assert case["schema_version"] == schema["properties"]["schema_version"]["enum"][0]
    _check(case, schema, schema)
