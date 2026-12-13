"""Containment pack: dry run by default, exact targets, hostile names stay inert."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from casezero.cli import main
from casezero.contain import build_plan, ps, write_pack
from casezero.synth import generate

STUBS = Path(__file__).parent / "fixtures" / "contain_stubs.ps1"
PWSH = shutil.which("pwsh") or (shutil.which("/opt/pwsh/pwsh"))
USER = "pat.o'neil@contoso.example"
HOSTILE_RULE = "x' ; Remove-Mailbox -Identity 'ceo' ; $(Write-Host pwned) ‘ \" # "
APP_ID = "11111111-2222-3333-4444-555555555555"


def _finding(detection: str, severity: str = "high", phase: str = "persistence", **facts) -> dict:
    return {"detection": detection, "title": detection, "severity": severity, "phase": phase, "user": USER,
            "timestamp": "2026-11-11T03:00:00Z", "summary": "test", "evidence": [f"ual:{detection}"], "ips": [],
            "facts": facts}


def _case() -> dict:
    return {
        "case_sha256": "abc123", "scope": {"platforms": ["microsoft365"]},
        "accounts": [
            {"user": USER, "verdict": "confirmed", "attacker_ips": ["192.0.2.10"]},
            {"user": "fine@contoso.example", "verdict": "no_evidence", "attacker_ips": []},
            {"user": "maybe@contoso.example", "verdict": "possible", "attacker_ips": []},
        ],
        "findings": [
            _finding("mailbox.suspicious_inbox_rule", rule_name=HOSTILE_RULE),
            _finding("mailbox.external_forwarding", forward_to="drop@evil.example"),
            _finding("identity.oauth_consent", app="Mail Sync", app_id=APP_ID, admin_consent=False),
            _finding("identity.oauth_consent", app="Admin App", app_id="not-a-guid'; whoami", admin_consent=False),
            _finding("mailbox.permission_granted", parameters={"User": "attacker@contoso.example", "AccessRights": "FullAccess"}),
            _finding("identity.mfa_method_added", severity="medium", method="Phone"),
            _finding("signin.device_code_phish", phase="initial_access"),
        ],
    }


def test_ps_literal_escapes_every_quote() -> None:
    assert ps("a'b") == "'a''b'"
    assert ps("a’b") == "'a’’b'"
    assert ps("line\nbreak") == "'line break'"
    assert ps(None) == "''"


def test_rule_name_with_control_characters_is_manual() -> None:
    case = _case()
    case["findings"][0]["facts"]["rule_name"] = "a\nb"
    steps = {s["key"]: s for s in build_plan(case)["accounts"][0]["steps"]}
    assert "rule" not in steps and steps["rule.manual"]["mode"] == "manual"


def test_plan_covers_only_active_accounts_and_scripts_exact_targets() -> None:
    plan = build_plan(_case())
    assert [a["user"] for a in plan["accounts"]] == [USER]
    steps = {s["key"]: s for s in plan["accounts"][0]["steps"]}
    assert steps["rule"]["rule_name"] == HOSTILE_RULE and steps["rule"]["mode"] == "scripted"
    assert steps["forwarding"]["forward_to"] == ["drop@evil.example"]
    assert steps["consent"]["app_id"] == APP_ID
    # An app id that isn't a GUID never reaches a filter: it becomes a manual step.
    assert steps["consent.manual"]["mode"] == "manual"
    assert steps["permission"]["grantee"] == "attacker@contoso.example"
    assert {"mfa", "device_code", "ips"} <= {k for k, s in steps.items() if s["mode"] == "manual"}
    assert list(steps)[:2] == ["sessions", "password"]


def test_google_account_gets_a_checklist_not_a_script(tmp_path: Path) -> None:
    generate("gws_aitm", 3, tmp_path / "gen")
    assert main(["triage", str(tmp_path / "gen" / "evidence"), "--out", str(tmp_path / "rep")]) in (0, 1)
    assert main(["contain", str(tmp_path / "rep")]) == 0
    pack = tmp_path / "rep" / "contain"
    plan = json.loads((pack / "plan.json").read_text(encoding="utf-8"))
    assert plan["accounts"] and {a["platform"] for a in plan["accounts"]} == {"google"}
    assert not list(pack.glob("*.ps1")) and list(pack.glob("checklist-*.md"))


def test_clean_case_writes_nothing_to_run(tmp_path: Path) -> None:
    case = _case()
    case["accounts"] = [a for a in case["accounts"] if a["verdict"] != "confirmed"]
    result = write_pack(case, tmp_path / "pack")
    assert result["files"] == ["README.md", "plan.json"]
    assert "nothing to contain" in (tmp_path / "pack" / "README.md").read_text(encoding="utf-8")


def test_cli_writes_pack_next_to_case(tmp_path: Path) -> None:
    generate("aitm", 3, tmp_path / "gen")
    assert main(["triage", str(tmp_path / "gen" / "evidence"), "--out", str(tmp_path / "rep")]) in (0, 1)
    assert main(["contain", str(tmp_path / "rep" / "case.json")]) == 0
    scripts = list((tmp_path / "rep" / "contain").glob("contain-*.ps1"))
    assert scripts
    body = scripts[0].read_text(encoding="utf-8-sig")
    assert "param([switch]$Apply)" in body and "Revoke-MgUserSignInSession" in body
    assert main(["contain", str(tmp_path / "missing")]) == 2


def _run(script: Path, apply: bool) -> list[str]:
    env = {**os.environ, "CZ_RULE": HOSTILE_RULE, "CZ_FWD": "smtp:drop@evil.example"}
    command = f". '{STUBS}'; & '{script}'{' -Apply' if apply else ''} *> $null; $global:Calls | ConvertTo-Json -Compress"
    done = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", command], capture_output=True, text=True,
                          env=env, timeout=120)
    assert done.returncode == 0, done.stderr
    calls = json.loads(done.stdout.strip() or "[]")
    return [calls] if isinstance(calls, str) else calls


@pytest.mark.skipif(PWSH is None, reason="PowerShell 7 (pwsh) is not installed")
def test_script_parses_and_hostile_values_stay_literal(tmp_path: Path) -> None:
    write_pack(_case(), tmp_path / "pack")
    script = next((tmp_path / "pack").glob("contain-*.ps1"))
    check = ("$e = $null; [System.Management.Automation.Language.Parser]::ParseFile("
             f"'{script}', [ref]$null, [ref]$e) | Out-Null; $e.Count")
    parsed = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", check], capture_output=True, text=True,
                            timeout=120)
    assert parsed.stdout.strip() == "0", parsed.stdout + parsed.stderr


@pytest.mark.skipif(PWSH is None, reason="PowerShell 7 (pwsh) is not installed")
def test_dry_run_changes_nothing_and_apply_touches_only_named_objects(tmp_path: Path) -> None:
    write_pack(_case(), tmp_path / "pack")
    script = next((tmp_path / "pack").glob("contain-*.ps1"))
    dry = _run(script, apply=False)
    assert dry == ["Connect-MgGraph", "Connect-ExchangeOnline"]
    folder = next(p for p in (tmp_path / "pack").iterdir() if p.is_dir())
    assert json.loads((folder / "before.json").read_text(encoding="utf-8-sig"))["user"] == USER

    applied = _run(script, apply=True)
    assert f"Revoke {USER}" in applied and f"Update-MgUser {USER}" in applied
    assert "Remove-InboxRule rule-1" in applied and "Remove-InboxRule rule-2" not in applied
    assert f"Set-Mailbox {USER}" in applied
    assert "Remove-Grant g1" in applied and "Remove-Grant g2" not in applied
    assert "Remove-MailboxPermission attacker@contoso.example FullAccess" in applied
    assert not any("pwned" in c or "ceo" in c for c in applied)


@pytest.mark.skipif(PWSH is None, reason="PowerShell 7 (pwsh) is not installed")
def test_forwarding_changed_since_triage_is_left_alone(tmp_path: Path) -> None:
    write_pack(_case(), tmp_path / "pack")
    script = next((tmp_path / "pack").glob("contain-*.ps1"))
    env = {**os.environ, "CZ_RULE": "other", "CZ_FWD": "smtp:accounts@partner.example"}
    command = f". '{STUBS}'; & '{script}' -Apply *> $null; $global:Calls | ConvertTo-Json -Compress"
    done = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", command], capture_output=True, text=True,
                          env=env, timeout=120)
    calls = json.loads(done.stdout.strip())
    assert not any(c.startswith("Set-Mailbox") or c.startswith("Remove-InboxRule") for c in calls)
