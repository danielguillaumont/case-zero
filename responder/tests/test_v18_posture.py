"""v18: root cause and hardening."""

import json

import pytest

from casezero import posture
from casezero.cli import main
from casezero.ingest import ingest
from casezero.synth import generate
from casezero.synth import posture as synth_posture
from casezero.triage import TriageInput, run


def _case(tmp_path, scenario, **kw):
    generate(scenario, 7, tmp_path / scenario, **kw)
    return run(TriageInput(evidence=tmp_path / scenario / "evidence", ip_context=tmp_path / scenario / "ground_truth.json"))


def _write(folder, files):
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (folder / name).write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.parametrize("scenario,control,status", [
    ("device_code", "block_device_code", "gap"),
    ("oauth_consent", "restrict_user_consent", "gap"),
    ("consentfix", "restrict_dev_tools", "gap"),
    ("spray", "mfa_everyone", "partial"),
    ("aitm", "phishing_resistant_mfa", "partial"),
    ("helpdesk_vishing", "helpdesk_verification", "not_in_export"),
])
def test_root_cause_is_confirmed_by_the_settings(tmp_path, scenario, control, status):
    case = _case(tmp_path, scenario, posture=True)
    root = case["posture"]["controls"][0]
    assert root["control"] == case["posture"]["root_control"]
    assert (root["control"], root["status"]) == (control, status)
    assert case["posture"]["configuration"] is True
    assert case["posture"]["root_cause"].startswith(root["title"])


def test_without_configuration_controls_are_check_by_hand(tmp_path):
    case = _case(tmp_path, "device_code")
    assert case["posture"]["configuration"] is False
    assert case["posture"]["checks"] == []
    assert {c["status"] for c in case["posture"]["controls"]} == {"not_in_export"}
    assert "would have stopped this" in case["posture"]["root_cause"]


def test_clean_tenant_has_no_root_cause(tmp_path):
    case = _case(tmp_path, "clean", posture=True)
    assert case["posture"]["root_cause"] is None
    assert case["posture"]["controls"] == []
    assert case["posture"]["checks"]  # the hardening checks still run


def test_configuration_is_hashed_not_parsed(tmp_path):
    generate("aitm", 7, tmp_path / "t", posture=True)
    result = ingest(tmp_path / "t" / "evidence")
    config = [f for f in result.files if f.role == "configuration"]
    assert len(config) == 4 and all(f.records == 0 and len(f.sha256) == 64 for f in config)
    assert result.configuration and set(result.configuration) == set(posture.CONFIG_FILES)


def test_posture_does_not_change_the_logs(tmp_path):
    generate("aitm", 3, tmp_path / "a")
    generate("aitm", 3, tmp_path / "b", posture=True)
    for path in (tmp_path / "a" / "evidence").rglob("*"):
        if path.is_file():
            assert path.read_bytes() == (tmp_path / "b" / "evidence" / path.relative_to(tmp_path / "a" / "evidence")).read_bytes()


def test_checks_read_real_policy_shapes(tmp_path):
    files = synth_posture.build("clean")
    folder = tmp_path / posture.CONFIG_FOLDER
    _write(folder, files)
    config = posture.load_config(tmp_path)
    checks = {c["control"]: c["status"] for c in posture.assess([], config)["checks"]}
    assert checks["mfa_everyone"] == "in_place"
    assert checks["block_legacy_auth"] == "in_place"
    assert checks["block_device_code"] == "in_place"
    assert checks["phishing_resistant_mfa"] == "partial"
    assert checks["restrict_user_consent"] == "partial"
    assert checks["protect_security_info"] == "in_place"


def test_disabled_and_report_only_policies_do_not_count(tmp_path):
    files = synth_posture.build("clean")
    for policy in files["ConditionalAccessPolicies.json"]["value"]:
        policy["state"] = "enabledForReportingButNotEnforced"
    _write(tmp_path / posture.CONFIG_FOLDER, files)
    checks = {c["control"]: c["status"] for c in posture.assess([], posture.load_config(tmp_path))["checks"]}
    assert checks["mfa_everyone"] == "gap" and checks["block_device_code"] == "gap"


def test_security_defaults_cover_mfa_and_legacy(tmp_path):
    _write(tmp_path / posture.CONFIG_FOLDER, {"SecurityDefaults.json": {"isEnabled": True}})
    checks = {c["control"]: c["status"] for c in posture.assess([], posture.load_config(tmp_path))["checks"]}
    assert checks["mfa_everyone"] == checks["block_legacy_auth"] == "in_place"


def test_hostile_configuration_is_survived(tmp_path):
    folder = tmp_path / posture.CONFIG_FOLDER
    folder.mkdir()
    (folder / "ConditionalAccessPolicies.json").write_text('{"value": [1, "x", {"state": "enabled", "conditions": []}]}')
    (folder / "AuthorizationPolicy.json").write_text("not json")
    (folder / "AuthenticationMethodsPolicy.json").write_text('{"authenticationMethodConfigurations": "nope"}')
    config = posture.load_config(tmp_path)
    result = posture.assess([], config)
    assert {c["control"] for c in result["checks"]} >= {"mfa_everyone", "restrict_user_consent"}
    assert next(c for c in result["checks"] if c["control"] == "restrict_user_consent")["status"] == "not_in_export"


def test_posture_command(tmp_path, capsys):
    generate("device_code", 7, tmp_path / "t", posture=True)
    assert main(["posture", str(tmp_path / "t" / "evidence")]) == 1
    assert "[GAP ] Block the device code flow" in capsys.readouterr().out
    assert main(["posture", str(tmp_path / "t" / "evidence" / posture.CONFIG_FOLDER), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["configuration"] is True
    assert main(["posture", str(tmp_path / "t")]) == 2


def test_report_has_root_cause_section(tmp_path):
    from casezero.report import render

    page = render(_case(tmp_path, "device_code", posture=True))
    assert 'id="rootcause"' in page and "Gap confirmed" in page and 'href="#rootcause"' in page


def test_collect_reads_settings_and_survives_refusal():
    from casezero.collect import CONFIG_ENDPOINTS, Graph, collect_configuration

    def transport(method, url, headers, body):
        assert method == "GET"
        if url.endswith("authorizationPolicy"):
            return 403, {}, json.dumps({"error": {"code": "Authorization_RequestDenied", "message": "no"}}).encode()
        if url.endswith("conditionalAccess/policies"):
            return 200, {}, json.dumps({"value": [{"id": "p1", "state": "enabled"}]}).encode()
        return 200, {}, json.dumps({"id": url.rsplit("/", 1)[-1]}).encode()

    saved, refused = collect_configuration(Graph(token="t", transport=transport))
    assert set(saved) | set(refused) == set(CONFIG_ENDPOINTS)
    assert list(refused) == ["AuthorizationPolicy.json"]
    assert saved["ConditionalAccessPolicies.json"] == {"value": [{"id": "p1", "state": "enabled"}]}


def test_google_fixes_point_at_the_google_console(tmp_path):
    generate("gws_aitm", 7, tmp_path / "g")
    case = run(TriageInput(evidence=tmp_path / "g" / "evidence", ip_context=tmp_path / "g" / "ground_truth.json"))
    hows = [c["how"] for c in case["posture"]["controls"]]
    assert hows and all(h.startswith("Google Admin console") for h in hows)
