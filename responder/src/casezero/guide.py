"""``case-zero guide``: the whole first hour, step by step, in plain language.

Most small-business incidents are handled by a generalist, not a forensic
specialist. The guide asks where the evidence is (or collects it, or makes a
demo), checks what it covers and explains each gap, triages, opens the
report and names the next three things to do. Every step prints the command
it ran, so the guided run teaches the expert path.
"""

from __future__ import annotations

import webbrowser
from collections.abc import Callable
from pathlib import Path
from typing import Any

Ask = Callable[[str], str]
Say = Callable[[str], None]

PLAIN = {
    "Entra sign-in logs": "who signed in, from where and with what",
    "Unified Audit Log": "what was done inside mailboxes and files",
    "Entra audit logs": "changes to accounts, MFA methods and apps",
    "Mailbox reads (MailItemsAccessed)": "which emails were opened",
    "Sent mail (Send)": "which emails were sent",
    "Message trace": "who received the attacker's emails",
    "Mailbox configuration": "inbox rules and forwarding older than the logs",
    "Google Workspace login audit": "who signed in to Google, from where, and what Google flagged",
    "Google Workspace account and token audit": "forwarding, recovery changes and apps given mail access",
    "OAuth grants (token audit)": "which apps users let into Gmail",
    "Okta System Log": "sign-ins, MFA pushes and new factors when Okta is the identity provider",
}


class Guide:
    def __init__(self, ask: Ask = input, say: Say = print, open_page: Callable[[str], Any] = webbrowser.open,
                 yes: bool = False) -> None:
        self.ask, self.say, self.open_page, self.yes = ask, say, open_page, yes

    def step(self, number: int, title: str) -> None:
        self.say("")
        self.say(f"Step {number}. {title}")
        self.say("-" * (len(title) + 9))

    def command(self, text: str) -> None:
        self.say(f"  (running: {text})")

    def confirm(self, question: str, default: bool = True) -> bool:
        if self.yes:
            return default
        hint = "[Y/n]" if default else "[y/N]"
        answer = self.ask(f"{question} {hint} ").strip().lower()
        return default if not answer else answer.startswith("y")

    # ------------------------------------------------------------- steps

    def evidence(self, given: str | None) -> tuple[Path, Path | None] | None:
        self.step(1, "Find the evidence")
        if not given and not self.yes:
            self.say("Case Zero reads Microsoft 365 log exports: a folder or a ZIP from Microsoft-Extractor-Suite, "
                     "Purview, the Entra admin center or `case-zero collect`.")
            given = self.ask("Path to the folder or ZIP (or 'demo' to try a synthetic incident): ").strip().strip('"')
        if not given:
            self.say("No evidence given. To pull logs from Microsoft 365 first, run:")
            self.say("  case-zero collect --tenant <yourtenant.onmicrosoft.com> --days 30 --triage")
            return None
        if given.lower() == "demo":
            from casezero.synth import generate

            out = Path("case-zero-demo")
            self.command(f"case-zero generate --scenario aitm --seed 7 --out {out} --message-trace --snapshot")
            generate("aitm", 7, out, message_trace=True, snapshot=True)
            self.say(f"  Made a synthetic tenant with a hidden phishing attack in {out / 'evidence'}.")
            return out / "evidence", out / "ground_truth.json"
        path = Path(given).expanduser()
        if not path.exists():
            self.say(f"  {path} doesn't exist. Check the path and run `case-zero guide` again.")
            return None
        return path, None

    def coverage(self, path: Path) -> bool:
        from casezero.coverage import measure
        from casezero.detections import unrunnable
        from casezero.evidence import open_evidence
        from casezero.ingest import ingest

        self.step(2, "Check what the evidence covers")
        self.command(f"case-zero doctor {path}")
        with open_evidence(path) as root:
            result = ingest(root)
        summary = result.summary()
        self.say(f"  Read {summary['events']:,} records from {summary['files_read']} file(s), "
                 f"{(summary['first_event'] or '?')[:10]} to {(summary['last_event'] or '?')[:10]}.")
        report = measure(result.events, unrunnable(result.events))
        missing = [c for c in report["checks"] if c["status"] == "missing"]
        for check in report["checks"]:
            mark = {"ok": "OK  ", "warn": "Gap ", "missing": "MISSING"}[check["status"]]
            meaning = PLAIN.get(check["check"])
            self.say(f"  {mark} {check['check']}" + (f" ({meaning})" if meaning else ""))
            if check["status"] != "ok":
                self.say(f"         {check['detail']}")
        if missing:
            self.say("  Without the missing logs some questions can't be answered, and the report will say which.")
            return self.confirm("Carry on with what you have?", default=True)
        return True

    def triage(self, path: Path, ip_context: Path | None, out: Path) -> dict[str, Any]:
        import json

        from casezero import exports
        from casezero.report import render
        from casezero.triage import TriageInput, run

        self.step(3, "Work out what happened")
        self.command(f"case-zero triage {path} --out {out}" + (f" --ip-context {ip_context}" if ip_context else ""))
        case = run(TriageInput(evidence=path, ip_context=ip_context))
        out.mkdir(parents=True, exist_ok=True)
        (out / "case.json").write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        (out / "report.html").write_text(render(case), encoding="utf-8")
        exports.write_all(case, out)
        self.say(f"  Verdict: {case['verdict_text']}.")
        for account in case["accounts"]:
            if account["verdict"] in ("confirmed", "likely", "possible"):
                self.say(f"  - {account['user']}: {account['verdict_text']}")
        return case

    def report(self, out: Path) -> None:
        self.step(4, "Read the report")
        page = (out / "report.html").resolve()
        self.say(f"  The full report is {page}. Every statement in it links to the log record behind it.")
        if self.confirm("Open it in your browser now?", default=not self.yes):
            self.open_page(page.as_uri())

    def next_steps(self, case: dict[str, Any], out: Path) -> list[str]:
        self.step(5, "Do these next")
        affected = [a for a in case["accounts"] if a["verdict"] in ("confirmed", "likely")]
        steps: list[str] = []
        if affected:
            worst = affected[0]
            for fix in worst["remediation"][:2]:
                steps.append(f"{fix['step']} for {worst['user']}: {fix['command']}")
            people = case["notify"]["people"]
            if people:
                steps.append(f"Warn the {len(people)} people who got the attacker's mail (list in {out / 'notify.csv'}).")
            else:
                steps.append(f"Check what else the account touched in the report, then hunt with {out / 'hunting.md'}.")
            if len(affected) > 1:
                steps.append(f"Repeat for the other {len(affected) - 1} affected account(s) listed above.")
        elif case["verdict"] == "possible":
            steps = ["Read the findings marked medium in the report and decide whether they are expected.",
                     "If you're unsure, widen the export to 90 days and run the guide again.",
                     "Add Get-InboxRule and Get-Mailbox exports to check for old footholds."]
        else:
            steps = ["Read 'What these logs cannot tell us' before calling this an all-clear.",
                     "If the export was short, collect 90 days and run the guide again.",
                     "Add Get-InboxRule and Get-Mailbox exports to check for footholds older than the logs."]
        money = case.get("money") or {}
        if money.get("counterparties"):
            steps.insert(0, f"Call the {len(money['counterparties'])} counterparties in {out / 'counterparties.csv'} on known "
                            "numbers about payments" + (": " + money["recall_advice"] if money.get("recall_advice") else "."))
        for number, text in enumerate(steps[:3], 1):
            self.say(f"  {number}. {text}")
        if affected:
            self.say("  Reviewed containment scripts for each account (nothing runs until you run them):")
            self.say(f"     case-zero contain {out}")
            self.say("  Draft warnings to partners and staff, and a summary for your insurer:")
            self.say(f"     case-zero letters {out}")
            self.say("  After the cleanup, prove it worked with:")
            self.say(f"     case-zero verify {out / 'case.json'} <logs exported after the cleanup>")
        return steps[:3]

    def run(self, evidence: str | None = None, out: str = "case-zero-report") -> int:
        self.say("Case Zero guide: from Microsoft 365 logs to a first-hour answer.")
        found = self.evidence(evidence)
        if not found:
            return 2
        path, ip_context = found
        if not self.coverage(path):
            self.say("Stopped. Add the missing exports and run the guide again.")
            return 1
        case = self.triage(path, ip_context, Path(out))
        self.report(Path(out))
        self.next_steps(case, Path(out))
        return 0
