"""Command line entry point: ``case-zero``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from casezero import __version__, exports
from casezero.collect import DEFAULT_CLIENT_ID, CollectError, CollectPlan, Graph, collect, device_code_token, urllib_transport
from casezero.evidence import open_evidence
from casezero.ingest import ingest
from casezero.reader import InputLimitError
from casezero.report import render
from casezero.safe_text import SafeStream
from casezero.synth import SCENARIOS, generate
from casezero.triage import TriageInput, run


def _cmd_ingest(args: argparse.Namespace) -> int:
    try:
        with open_evidence(Path(args.evidence)) as root:
            result = ingest(root)
    except (NotADirectoryError, InputLimitError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", encoding="utf-8") as handle:
            for event in result.events:
                handle.write(json.dumps(event.to_json(), ensure_ascii=False, separators=(",", ":")) + "\n")

    report = {
        "summary": result.summary(),
        "files": [_slots(file) for file in result.files],
        "issues": [_slots(issue) for issue in result.issues[: args.max_issues]],
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_summary(report)
    return 0 if result.events else 1


def _slots(obj: object) -> dict:
    return {name: getattr(obj, name) for name in obj.__slots__}  # type: ignore[attr-defined]


def _print_summary(report: dict) -> None:
    summary = report["summary"]
    print(f"Events:        {summary['events']}")
    for source, count in summary["by_source"].items():
        print(f"  {source:<13}{count}")
    if summary["missing_sources"]:
        print(f"Missing:       {', '.join(summary['missing_sources'])} (findings that need them will say so)")
    print(f"Users:         {summary['users']}")
    print(f"Window:        {summary['first_event']} -> {summary['last_event']}")
    print(f"Files:         {summary['files_read']} read, {summary['files_skipped']} skipped")
    print(f"Duplicates:    {summary['duplicates_removed']} removed")
    print(f"Unrecognized:  {summary['unrecognized_records']} records")
    print(f"Rejected:      {summary['rejected_records']} records")
    for issue in report["issues"]:
        print(f"  ! {issue['file']} {issue['locator']}: {issue['reason']}")


def _cmd_triage(args: argparse.Namespace) -> int:
    try:
        case = run(
            TriageInput(
                evidence=Path(args.evidence),
                ip_context=Path(args.ip_context) if args.ip_context else None,
                ip_db=Path(args.ip_db) if args.ip_db else None,
                tenant_domains=tuple(args.domain or ()),
                allowlist=Path(args.allow) if getattr(args, "allow", None) else None,
                intel=tuple(Path(p) for p in (getattr(args, "intel", None) or ())),
                checks=tuple(Path(p) for p in (getattr(args, "checks", None) or ())),
                sigma=tuple(Path(p) for p in (getattr(args, "sigma", None) or ())),
            )
        )
    except (NotADirectoryError, FileNotFoundError, InputLimitError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if getattr(args, "previous", None):
        from casezero.diff import compare, headline

        try:
            previous = json.loads(Path(args.previous).read_text(encoding="utf-8"))
            case["since_last_run"] = compare(previous, case)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"error: --previous: cannot read {args.previous}: {exc}", file=sys.stderr)
            return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "case.json").write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "report.html").write_text(render(case), encoding="utf-8")
    exported = exports.write_all(case, out)

    print(f"Verdict: {case['verdict_text']}")
    for account in case["accounts"]:
        if account["verdict"] == "no_evidence":
            continue
        print(f"  {account['user']}: {account['verdict_text']}")
        for key in ("first_access", "mfa_bypass", "persistence", "still_active"):
            print(f"    {key.replace('_', ' ')}: {account['answers'][key]['answer']}")
    if case["suppressed"]:
        print(f"  {len(case['suppressed'])} finding(s) suppressed by the allowlist (listed in the report).")
    if case.get("since_last_run"):
        print(headline(case["since_last_run"]))
    trust = case.get("trust") or {"level": "intact", "issues": []}
    if trust["level"] != "intact":
        print(f"Evidence: {trust['level']}. " + "; ".join(i["title"] for i in trust["issues"][:3]) + ".")
    posture = case.get("posture") or {}
    if posture.get("root_cause"):
        print(f"Root cause: {posture['root_cause']}")
    print(f"Report: {out / 'report.html'}")
    print(f"Exports: {', '.join(exported)} (Timesketch timeline, indicators, STIX 2.1)")
    print(f"Case fingerprint: {case['case_sha256']}")
    if getattr(args, "strict", False):
        # For scripts and RMM checks: 3 the evidence is questionable or tampered with (whatever the verdict),
        # 1 an account is compromised or likely compromised, 0 nothing found in intact evidence. 2 is an error.
        if trust["level"] != "intact":
            return 3
        return 1 if case["verdict"] in ("confirmed", "likely") else 0
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    from casezero.coverage import measure
    from casezero.detections import unrunnable

    try:
        with open_evidence(Path(args.evidence)) as root:
            result = ingest(root)
    except (NotADirectoryError, InputLimitError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    summary = result.summary()
    cov = measure(result.events, unrunnable(result.events))
    if args.json:
        print(json.dumps({"summary": summary, "coverage": cov}, indent=2))
    else:
        print(f"{summary['events']:,} events from {len(result.files)} file(s), "
              f"{summary['first_event'] or '?'} to {summary['last_event'] or '?'}")
        marks = {"ok": "ok  ", "warn": "WARN", "missing": "MISS"}
        for item in cov["checks"]:
            print(f"  [{marks[item['status']]}] {item['check']}: {item['detail']}")
        for name, info in cov["sources"].items():
            for gap in info["gaps"]:
                print(f"  gap in {info['label']}: {gap['from']} to {gap['to']} ({gap['hours']} h)")
        unread = summary["unrecognized_records"] + summary["rejected_records"]
        if unread:
            print(f"  {unread:,} record(s) not understood. Run 'case-zero ingest' for the list.")
    worst = {item["status"] for item in cov["checks"]}
    return 1 if "missing" in worst else 0


def _cmd_posture(args: argparse.Namespace) -> int:
    from casezero.posture import CONFIG_FILES, CONFIG_FOLDER, GAP, assess, load_config

    try:
        with open_evidence(Path(args.evidence)) as root:
            config = load_config(root, bare=True)
    except (NotADirectoryError, FileNotFoundError, InputLimitError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if config is None:
        print(f"error: no tenant configuration found. Expected {CONFIG_FOLDER}/ with "
              f"{', '.join(CONFIG_FILES.values())}; 'case-zero collect' writes it.", file=sys.stderr)
        return 2
    result = assess([], config)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"Tenant hardening check ({len(result['configuration_files'])} configuration file(s))")
        marks = {"gap": "GAP ", "partial": "PART", "in_place": "ok  ", "not_in_export": "?   "}
        for check in result["checks"]:
            print(f"  [{marks[check['status']]}] {check['title']}: {check['shows']}")
            if check["status"] in ("gap", "partial"):
                print(f"         {check['how']}")
    # 1 when a gap is confirmed, so a scheduled run can alert on it.
    return 1 if any(c["status"] == GAP for c in result["checks"]) else 0


def _report_inputs(folder: Path) -> tuple[dict, list[dict]]:
    case = json.loads((folder / "case.json").read_text(encoding="utf-8"))
    journal: list[dict] = []
    if (folder / "journal.jsonl").is_file():
        from casezero.journal import verify as verify_journal

        chain = verify_journal(folder)
        journal = chain["entries"]  # only the entries the hash chain vouches for
        if not chain["ok"]:
            print(f"warning: journal: {chain['broken']['reason']}; entries after the break are left out.", file=sys.stderr)
    return case, journal


def _clock_times(args: argparse.Namespace):
    from datetime import date

    from casezero.clocks import Times, parse_time, parse_zone

    zone = parse_zone(args.tz)
    return Times(
        aware=parse_time(args.aware, zone),
        determined=parse_time(args.determined, zone) if args.determined else None,
        classified=parse_time(args.classified, zone) if args.classified else None,
        extortion_paid=parse_time(args.extortion_paid, zone) if args.extortion_paid else None,
        zone=zone,
        holidays=frozenset(date.fromisoformat(d) for d in (args.holiday or ())),
        dora_strict=args.dora_strict,
    )


def _cmd_clocks(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from casezero.clocks import ClockError, compute, markdown, parse_time, parse_zone

    folder = Path(args.report)
    try:
        case, journal = _report_inputs(folder)
        times = _clock_times(args)
        now = parse_time(args.now, parse_zone(args.tz)) if args.now else datetime.now(timezone.utc)
        result = compute(case, times, [r.strip() for r in args.regimes.split(",") if r.strip()], now, journal)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    (folder / "clocks.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (folder / "notification-facts.md").write_text(markdown(result), encoding="utf-8")
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    marks = {"overdue": "OVERDUE", "due_soon": "SOON   ", "open": "       ", "not_started": "-      "}
    print(f"Aware {result['aware']}; times in {result['zone']}")
    for regime in result["regimes"]:
        for row in regime["deadlines"]:
            left = f"{row['hours_left']:>7.1f} h" if row["hours_left"] is not None else "        "
            print(f"  {marks[row['status']]} {row['due_local'] or 'not started':<22} {left}  {regime['name']}: {row['report']}")
    blanks = sum(1 for r in result["regimes"] for f in r["facts"] if f["value"] is None) + \
        sum(len(r["by_hand"]) for r in result["regimes"])
    print(f"Fact sheet: {folder / 'notification-facts.md'} ({blanks} item(s) to fill in by hand)")
    print(result["disclaimer"])
    return 1 if any(d["status"] == "overdue" for r in result["regimes"] for d in r["deadlines"]) else 0


def _cmd_review(args: argparse.Namespace) -> int:
    from casezero.clocks import parse_time, parse_zone
    from casezero.review import markdown

    folder = Path(args.report)
    try:
        case, journal = _report_inputs(folder)
        aware = parse_time(args.aware, parse_zone(args.tz)) if args.aware else None
        verify = json.loads(Path(args.verify).read_text(encoding="utf-8")) if args.verify else None
        clocks = json.loads((folder / "clocks.json").read_text(encoding="utf-8")) if (folder / "clocks.json").is_file() else None
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if aware is None and clocks:
        aware = parse_time(clocks["aware"])
    text = markdown(case, journal, aware, verify, (folder / "custody.json").is_file(), clocks)
    (folder / "review.md").write_text(text, encoding="utf-8")
    print(f"Post-incident review draft: {folder / 'review.md'}")
    return 0


def _cmd_collect(args: argparse.Namespace) -> int:
    try:
        if args.platform == "okta":
            import os

            from casezero.collect_okta import TOKEN_ENV as OKTA_TOKEN, collect_okta

            manifest = collect_okta(Path(args.out), args.days, args.org or "", os.environ.get(OKTA_TOKEN, ""),
                                    urllib_transport)
        elif args.platform == "google":
            import os

            from casezero.collect_google import TOKEN_ENV, collect_google

            manifest = collect_google(Path(args.out), args.days, os.environ.get(TOKEN_ENV, ""), urllib_transport)
        else:
            if not args.tenant:
                raise CollectError("--tenant is required for Microsoft 365.")
            token = device_code_token(args.tenant, args.client_id, urllib_transport)
            graph = Graph(token=token, transport=urllib_transport)
            manifest = collect(CollectPlan(out=Path(args.out), days=args.days, users=args.user or []), graph)
    except CollectError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"Collected {sum(s['records'] for s in manifest['sources'].values()):,} records into {Path(args.out) / 'evidence'}")
    if args.triage:
        args.evidence = str(Path(args.out) / "evidence")
        args.ip_context = None
        args.domain = None
        args.out = str(Path(args.out) / "report")
        return _cmd_triage(args)
    return 0


def _cmd_contain(args: argparse.Namespace) -> int:
    from casezero.contain import write_pack

    source = Path(args.case)
    case_path = source / "case.json" if source.is_dir() else source
    if not case_path.is_file():
        print(f"error: no case.json at {case_path}", file=sys.stderr)
        return 2
    case = json.loads(case_path.read_text(encoding="utf-8"))
    out = Path(args.out) if args.out else case_path.parent / "contain"
    result = write_pack(case, out)
    accounts = result["plan"]["accounts"]
    if not accounts:
        print(f"No confirmed or likely compromised account: nothing to contain. Wrote {out / 'README.md'}.")
        return 0
    for account in accounts:
        scripted = sum(1 for s in account["steps"] if s["mode"] == "scripted")
        print(f"  {account['user']}: {scripted} scripted, {len(account['steps']) - scripted} manual step(s)")
    print(f"Wrote the containment pack to {out}. Nothing has been changed: read each script, run it without -Apply "
          "first, then with -Apply.")
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    from casezero.watch import WatchError, load, run_once, schedule_hint

    path = Path(args.config)
    if args.schedule:
        print(schedule_hint(path, args.schedule))
        return 0
    try:
        config = load(path)
    except WatchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    summary = run_once(config)
    for row in summary["tenants"]:
        line = f"  {row['tenant']}: {row['result']}"
        if row.get("verdict"):
            line += f", {row['verdict']}"
        if row.get("alerts"):
            line += f", {len(row['alerts'])} alert(s)"
        if row.get("error"):
            line += f" ({row['error']})"
        print(line)
    print(f"{summary['alerts']} alert(s), {summary['failed']} failed. State in {config.state}.")
    return 2 if summary["failed"] == len(summary["tenants"]) else 1 if summary["alerts"] else 0


def _cmd_letters(args: argparse.Namespace) -> int:
    from casezero.letters import write_letters

    source = Path(args.case)
    case_path = source / "case.json" if source.is_dir() else source
    if not case_path.is_file():
        print(f"error: no case.json at {case_path}", file=sys.stderr)
        return 2
    case = json.loads(case_path.read_text(encoding="utf-8"))
    out = Path(args.out) if args.out else case_path.parent / "letters"
    files = write_letters(case, out, org=args.org, contact=args.contact, lang=args.lang)
    print(f"Wrote {len(files)} draft file(s) to {out}. Nothing has been sent: read and edit each draft, then send it "
          "yourself.")
    return 0


def _cmd_app(args: argparse.Namespace) -> int:
    import webbrowser

    from casezero.app import serve

    server, app = serve(Path(args.cases), args.port)
    url = f"http://127.0.0.1:{server.server_address[1]}{app.url('/')}"
    print(f"Case Zero is running at {url}")
    print("It listens on this computer only. Keep this window open, and press Ctrl+C to stop.")
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _cmd_decide(args: argparse.Namespace) -> int:
    from datetime import date

    from casezero.decisions import DecisionError, candidates, combined_allowlist, decide

    folder = Path(args.folder)
    case_path = folder / "case.json"
    if not case_path.is_file():
        print(f"error: no case.json in {folder}", file=sys.stderr)
        return 2
    case = json.loads(case_path.read_text(encoding="utf-8"))
    if args.list or args.finding is None:
        for number, f in enumerate(candidates(case), 1):
            print(f"  {number:>3}. [{f['severity']}] {f['user']}: {f['title']} at {f['timestamp']}")
        if not candidates(case):
            print("No medium or high findings to decide on.")
        return 0
    try:
        expires = date.fromisoformat(args.expires) if args.expires else None
        record = decide(folder, args.finding, args.reason or "", args.by or "", expires, args.force)
    except (DecisionError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"Recorded: {record['finding']['title']} for {record['finding']['user']} is expected ({record['reason']}).")
    if not args.evidence:
        print(f"Re-run the triage with --allow {folder / 'decisions.allow.toml'} to apply it.")
        return 0
    allow = combined_allowlist(folder, Path(args.allow) if args.allow else None)
    return main(["triage", args.evidence, "--out", str(folder), "--allow", str(allow)]
                + (["--ip-context", args.ip_context] if args.ip_context else []))


def _cmd_version(args: argparse.Namespace) -> int:
    import platform

    try:
        from casezero import _build  # written by the release workflow

        commit, built = _build.COMMIT, f"release build of commit {_build.COMMIT}"
    except ImportError:
        commit, built = None, "source checkout (not a release build)"
    from casezero.detections import PACK_VERSION

    print(f"case-zero {__version__}")
    print(f"Build:           {built}")
    print(f"Detection pack:  {PACK_VERSION[:16]}")
    print(f"Python:          {platform.python_version()} on {platform.system()} {platform.machine()}")
    if commit:
        print("Verify this download:")
        print("  sha256sum -c SHA256SUMS            (or Get-FileHash case-zero.exe on Windows)")
        print("  gh attestation verify case-zero.exe --repo danielguillaumont/case-zero")
        print(f"  https://github.com/danielguillaumont/case-zero/tree/{commit}")
    return 0


def _cmd_sigma(args: argparse.Namespace) -> int:
    from collections import Counter

    from casezero.sigma import SigmaError, load_rules

    try:
        rules, refused = load_rules([Path(p) for p in args.paths])
    except SigmaError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"runs": [{"id": r.id, "title": r.title, "level": r.level, "source": r.source.value,
                                    "path": r.path} for r in rules], "refused": refused}, indent=2))
        return 0 if rules or not refused else 1
    if not args.quiet:
        for rule in rules:
            print(f"runs     {rule.level:<6}  {rule.source.value:<16}  {rule.title}  ({rule.path})")
        for item in refused:
            print(f"refused  {item['path']}: {item['reason']}")
    reasons = Counter(item["reason"] for item in refused)
    print(f"{len(rules)} rule(s) run, {len(refused)} refused.")
    for reason, count in reasons.most_common():
        print(f"  {count:>4} refused: {reason}")
    if args.strict:
        other = [item for item in refused if "Case Zero reads" not in item["reason"]
                 and "another log schema" not in item["reason"]]
        for item in other:
            print(f"strict: {item['path']} refused for its syntax: {item['reason']}")
        if other:
            return 1
    return 0 if rules or not refused else 1


def _cmd_checks(args: argparse.Namespace) -> int:
    from casezero.checks import CheckError, load, run_examples

    try:
        checks = load([Path(p) for p in args.paths])
    except (CheckError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.checks_command == "list":
        for check in checks.checks:
            ops = ", ".join(sorted(check.operations)) or "any operation"
            print(f"{check.id}  [{check.severity}] {check.title}")
            print(f"    {check.file}: {', '.join(s.value for s in check.logs)}; {ops}; {len(check.where)} condition(s)"
                  + (f"; {check.count} per {check.per}" + (f" within {check.within}" if check.within else "")
                     if check.count > 1 or check.within else ""))
        print(f"{len(checks.checks)} check(s) in {len(checks.files)} file(s), set {checks.sha256[:16]}")
        return 0
    results = run_examples(checks)
    for r in results:
        mark = "ok  " if r["ok"] else "FAIL"
        print(f"{mark} {r['check']} example {r['example']}" + (f": {r['reason']}" if r["reason"] else ""))
    failed = sum(not r["ok"] for r in results)
    print(f"{len(results) - failed} of {len(results)} example(s) passed across {len(checks.checks)} check(s).")
    return 1 if failed else 0


def _cmd_intel(args: argparse.Namespace) -> int:
    from casezero.intel import export_rows, to_csv

    rows = []
    for source in args.cases:
        path = Path(source)
        path = path / "case.json" if path.is_dir() else path
        try:
            case = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"error: {path}: {exc}", file=sys.stderr)
            return 2
        rows += export_rows(case, args.label or None)
    seen, unique = set(), []
    for row in rows:
        if (row["type"], row["value"]) not in seen:
            seen.add((row["type"], row["value"]))
            unique.append(row)
    Path(args.out).write_text(to_csv(unique), encoding="utf-8")
    print(f"Wrote {len(unique)} indicator(s) to {args.out}. No account names or message content are included.")
    return 0


def _cmd_journal(args: argparse.Namespace) -> int:
    from casezero.journal import JournalError, add, merge, verify
    from casezero.safe_text import one_line

    folder = Path(args.folder)
    try:
        if args.journal_command == "add":
            entry = add(folder, " ".join(args.text), args.by, args.kind)
            print(f"Entry {entry['seq']} added ({entry['kind']}, {entry['at']}), hash {entry['hash'][:16]}.")
            return 0
        if args.journal_command == "merge":
            result = merge(folder, Path(args.other))
            print(f"Merged: {result['shared']} shared entr{'y' if result['shared'] == 1 else 'ies'}, {result['added']} "
                  f"added from {args.other}; the journal now has {result['entries']}.")
            return 0
        state = verify(folder)
    except JournalError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.journal_command == "show":
        for entry in state["entries"]:
            print(f"{entry['seq']:>4}  {entry['at']}  {one_line(entry['by'], 40):<20}  {entry['kind']:<8}  "
                  f"{one_line(entry['text'], 500)}")
    if state["ok"]:
        note = (f"; {len(state['other_case'])} written against an earlier run of the case" if state["other_case"] else "")
        print(f"Journal intact: {len(state['entries'])} entr{'y' if len(state['entries']) == 1 else 'ies'}{note}"
              + (f", head {state['head'][:16]}." if state["entries"] else "."))
        return 0
    broken = state["broken"]
    print(f"Journal BROKEN at entry {broken['seq']}: {broken['reason']}.")
    return 1


def _cmd_bundle(args: argparse.Namespace) -> int:
    from casezero.custody import CustodyError, build, sign, verify

    folder = Path(args.folder)
    evidence = Path(args.evidence) if args.evidence else None
    try:
        if args.verify:
            result = verify(folder, evidence, Path(args.signers) if args.signers else None)
            for check in result["checks"]:
                print(f"  [{'ok' if check['status'] == 'ok' else '!!'}] {check['item']}: {check['status']}")
            state = "signed and " if result["signed"] else ""
            print(f"Bundle {'intact' if result['ok'] else 'NOT intact'}: {state}{len(result['checks'])} check(s), "
                  f"case {result['case_sha256'][:16]}, bundled {result['created']}.")
            return 0 if result["ok"] else 1
        custody = build(folder, evidence, args.operator)
        if args.sign_key:
            sign(folder, Path(args.sign_key).expanduser(), args.operator)
    except CustodyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    ev = custody["evidence"]
    print(f"Wrote {folder / 'custody.json'}: {len(custody['outputs'])} output(s), {len(ev['files'])} evidence file(s)"
          + (", signed" if args.sign_key else "") + ".")
    if custody["problems"]:
        print("Evidence changed or missing since triage: " + ", ".join(custody["problems"][:10]), file=sys.stderr)
        return 1
    if not ev["reverified"]:
        print("Evidence hashes are the ones recorded at triage. Add --evidence to re-hash the files now.")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    from casezero.report import render_verify
    from casezero.verify import verify

    try:
        case = json.loads(Path(args.case).read_text(encoding="utf-8"))
        result = verify(case, Path(args.evidence))
    except (OSError, json.JSONDecodeError, NotADirectoryError, InputLimitError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "verify.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "verify.html").write_text(render_verify(case, result), encoding="utf-8")
    marks = {"pass": "ok  ", "fail": "FAIL", "unknown": "??  "}
    for check in result["checks"]:
        print(f"  [{marks[check['status']]}] {check['account']}: {check['check']}. {check['detail']}")
    print(f"Cleanup: {result['status'].upper()} ({result['counts']['pass']} passed, {result['counts']['fail']} failed, "
          f"{result['counts']['unknown']} unknown)")
    print(f"Report: {out / 'verify.html'}")
    return 0 if result["status"] == "pass" else 1


def _cmd_dataset(args: argparse.Namespace) -> int:
    from casezero.synth.dataset import build, verify

    root = Path(args.out)
    if args.verify:
        problems = verify(root)
        for problem in problems:
            print(f"  ! {problem}")
        print("Dataset verified." if not problems else f"{len(problems)} problem(s).")
        return 0 if not problems else 1
    if args.edition == "v2":
        from casezero.synth.tenant import V1_SCENARIOS, V2_SCENARIOS

        # bec-synth-v2 is frozen at the eight scenarios it was published with.
        manifest = build(root, list(range(1, args.seeds + 1)), scenarios=V1_SCENARIOS + V2_SCENARIOS,
                         randomize=True, version="2.0")
    else:
        manifest = build(root, list(range(1, args.seeds + 1)))
    print(f"Wrote {manifest['cases']} cases ({len(manifest['files'])} files) to {root}")
    return 0


def _seeds(text: str) -> list[int]:
    seeds: list[int] = []
    for part in text.split(","):
        if "-" in part:
            low, high = (int(x) for x in part.split("-", 1))
            seeds.extend(range(low, high + 1))
        elif part.strip():
            seeds.append(int(part))
    if not seeds or len(seeds) > 10_000:
        raise ValueError("give between 1 and 10000 seeds")
    return seeds


def _cmd_evaluate(args: argparse.Namespace) -> int:
    from casezero.evaluate import evaluate, markdown

    try:
        seeds = _seeds(args.seeds)
    except ValueError as exc:
        print(f"error: --seeds: {exc}", file=sys.stderr)
        return 2
    result = evaluate(seeds, randomize=not args.fixed, noise=args.noise, evasive=args.evasive)
    text = markdown(result)
    print(text, end="")
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        out.with_suffix(".json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    summary = result["summary"]
    failures = []
    if (summary["detection_rate"] or 0) < args.min_detection:
        failures.append(f"detection rate {summary['detection_rate']:.3f} < {args.min_detection}")
    if (summary["precision"] or 0) < args.min_precision:
        failures.append(f"precision {summary['precision']:.3f} < {args.min_precision}")
    if (summary["indicator_recall"] or 0) < args.min_indicator_recall:
        failures.append(f"attacker IP recall {summary['indicator_recall']:.3f} < {args.min_indicator_recall}")
    calibration = (result.get("learning") or {}).get("calibration_error")
    if args.max_calibration_error is not None and calibration is not None and calibration > args.max_calibration_error:
        failures.append(f"calibration error {calibration:.3f} > {args.max_calibration_error}")
    if args.max_false_accounts is not None and summary["false_accounts"] > args.max_false_accounts:
        failures.append(f"{summary['false_accounts']} innocent accounts flagged > {args.max_false_accounts}")
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    return 1 if failures else 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    from casezero.casetools import CaseError
    from casezero.mcp import serve

    try:
        # stdout carries the protocol: write it raw, not through the terminal sanitiser (the JSON is escaped).
        return serve([Path(p) for p in args.cases], stdout=sys.__stdout__)
    except CaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _cmd_ask(args: argparse.Namespace) -> int:
    import os

    from casezero import ask
    from casezero.casetools import CaseError, load_case

    try:
        case = load_case(Path(args.case))
        endpoint = ask.check_endpoint(args.endpoint, args.allow_remote)
        key = os.environ.get(args.api_key_env) if args.api_key_env else None
        if args.draft:
            result = ask.draft(case, args.draft, endpoint, args.model, key)
            text = ask.markdown(result, f"Draft {args.draft} summary")
        else:
            if not args.question:
                print("error: ask needs a question, or --draft", file=sys.stderr)
                return 2
            result = ask.ask(case, args.question, endpoint, args.model, key)
            text = ask.render(result["sentences"]) + "\n"
    except (CaseError, ask.AskError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if result["planted_records"]:
        print(f"Warning: {len(result['planted_records'])} record(s) in this case hold text aimed at AI tools "
              "(defanged before the model saw it).", file=sys.stderr)
    print(text, end="")
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    return 0 if result["backed"] == result["total"] else 1


def _cmd_email(args: argparse.Namespace) -> int:
    from casezero.mailcheck import DANGER, check, check_many, many_report, text_report, to_json

    try:
        path = Path(args.message)
        if args.message != "-" and (path.is_dir() or path.suffix.lower() == ".mbox"):
            many = check_many(path, tuple(args.known or ()))
            print(to_json(many) if args.json else many_report(many))
            return 2 if many["counts"][DANGER] else 0
        data = sys.stdin.buffer.read() if args.message == "-" else Path(args.message).read_bytes()
        result = check(data, tuple(args.known or ()))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(to_json(result) if args.json else text_report(result))
    return 2 if result["verdict"] == DANGER else 0


def _load_case(where: str) -> dict:
    path = Path(where)
    return json.loads((path / "case.json" if path.is_dir() else path).read_text(encoding="utf-8"))


def _cmd_explain(args: argparse.Namespace) -> int:
    from casezero import plain

    try:
        print(plain.text(_load_case(args.report)))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"error: cannot read {args.report}: {exc}", file=sys.stderr)
        return 1
    return 0


RECALL_QUESTIONS = (("amount", "How much was sent? (such as 48200.00)"), ("sent", "When was it sent? (such as 2026-11-12 14:30)"),
                    ("payer_bank", "Your bank"), ("payee", "Name on the account it went to"), ("payee_bank", "Their bank"),
                    ("payee_country", "Country of their bank"), ("reference", "Payment reference, if you have it"))


def _cmd_recall(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from casezero import recall

    fields = {key: getattr(args, key) for key, _ in RECALL_QUESTIONS}
    if not (fields["amount"] and fields["sent"]):
        if not sys.stdin.isatty():
            print("error: give --amount and --sent.", file=sys.stderr)
            return 1
        print("Money sent to a fraudster? Answer what you can and press Enter to skip the rest. Don't type account numbers.")
        for key, question in RECALL_QUESTIONS:
            fields[key] = fields[key] or input(f"{question}: ").strip()
    try:
        paid = recall.payment(fields.pop("amount") or "", fields.pop("sent") or "", args.currency, args.timezone,
                              payer=args.payer or "", **{k: v or "" for k, v in fields.items()})
        pack = recall.build(paid, datetime.now(timezone.utc), args.country, _load_case(args.case) if args.case else None)
        files = recall.write(pack, Path(args.out))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(pack["clock"]["text"] + "\n")
    for number, step in enumerate(pack["script"], 1):
        print(f"{number}. {step}")
    print(f"\nWritten to {args.out}: {', '.join(files)}. Nothing was sent.")
    return 0


def _cmd_autopilot(args: argparse.Namespace) -> int:
    from casezero import autopilot

    home = Path(args.home).expanduser()
    try:
        if args.autopilot_action == "setup":
            planned = autopilot.plan(home, args.every, args.at, args.on)
            watch_file = autopilot.setup(home, Path(args.evidence).expanduser(), args.every, args.name)
            print(f"Each run checks the logs in {args.evidence} and writes {home / 'digest.html'}.\nSettings: {watch_file}\n")
            if args.apply:
                autopilot.install(planned)
                print(f"Done. It runs every {args.every} at {args.at}. To stop it: case-zero autopilot remove")
            else:
                print(f"This is the scheduled task it would add. Nothing has been added yet:\n  {planned['shown']}\n\n"
                      "Run the same command with --apply to add it, or 'case-zero autopilot run' to try it once now.")
        elif args.autopilot_action == "remove":
            print("Removed. Your settings and past reports are still there." if autopilot.remove() else "There was no Case Zero task to remove.")
        else:
            result = autopilot.run_once(home)
            print(autopilot.text(result))
            return 1 if result["counts"]["act"] else 3 if result["counts"]["broken"] or result["counts"]["blind"] else 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def _cmd_spot(args: argparse.Namespace) -> int:
    from datetime import date

    from casezero import spot

    try:
        day = date.fromisoformat(args.date) if args.date else date.today()
    except ValueError:
        print("error: --date looks like 2027-01-05.", file=sys.stderr)
        return 2
    print(f"Case of the day, {day.isoformat()}\n")
    try:
        spot.play(spot.puzzle(spot.number_for(day, spot.CASES)))
    except (EOFError, KeyboardInterrupt):
        print()
    return 0


def _cmd_scorecard(args: argparse.Namespace) -> int:
    from casezero import scorecard

    try:
        if args.labels:
            result = scorecard.own(Path(args.labels), Path(args.ip_db) if args.ip_db else None)
            text = scorecard.own_text(result)
        else:
            result = scorecard.degraded(_seeds(args.seeds))
            text = scorecard.markdown(result)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(text)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
        out.with_suffix(".json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 0


def _cmd_guide(args: argparse.Namespace) -> int:
    from casezero.guide import Guide

    try:
        return Guide(yes=args.yes).run(args.evidence, args.out)
    except (NotADirectoryError, InputLimitError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (KeyboardInterrupt, EOFError):
        print("\nStopped.")
        return 130


def _cmd_diff(args: argparse.Namespace) -> int:
    """Compare two case.json files from the same tenant."""
    from casezero.diff import compare, markdown

    try:
        old, new = (json.loads(Path(p).read_text(encoding="utf-8")) for p in (args.old, args.new))
        result = compare(old, new)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(result, indent=2) + "\n" if args.json else markdown(result)
    print(text, end="")
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    return 1 if result["worse"] else 0


def _cmd_sweep(args: argparse.Namespace) -> int:
    """Triage every tenant under a folder and write a portfolio page."""
    from casezero.sweep import sweep

    out = Path(args.out)
    print(f"Sweeping {args.folder}...")
    try:
        portfolio = sweep(Path(args.folder), out, workers=args.workers, ip_db=args.ip_db)
    except (NotADirectoryError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    counts = portfolio["counts"]
    print(f"{len(portfolio['tenants'])} tenant(s): {counts['confirmed']} compromised, {counts['likely']} likely, "
          f"{counts['possible']} worth a look, {counts['no_evidence']} no evidence, {counts['failed']} failed.")
    print(f"Portfolio: {out / 'index.html'}")
    return 1 if portfolio["attention"] else 0


def _cmd_bench(args: argparse.Namespace) -> int:
    """Time triage on a tenant-sized synthetic month and grade its verdict."""
    import tempfile

    from casezero.synth.bench import run as bench

    if not 8 <= args.seats <= 20_000:
        print("error: --seats must be between 8 and 20000", file=sys.stderr)
        return 2
    if args.out:
        result = bench(Path(args.out), args.seats, args.seed)
    else:
        with tempfile.TemporaryDirectory(prefix="case-zero-bench-") as scratch:
            result = bench(Path(scratch), args.seats, args.seed)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        memory = f"{result['peak_rss_mb']} MB" if result["peak_rss_mb"] else "not reported on this OS"
        print(f"Tenant:   {result['seats']} mailboxes, {result['days']} days, {result['records']:,} records "
              f"({result['evidence_mb']} MB of exports)")
        print(f"Triage:   {result['triage_seconds']} s (ingest {result['ingest_seconds']} s, "
              f"analysis {result['analyze_seconds']} s), {result['events_per_second']:,} events/s")
        print(f"Memory:   peak {memory}")
        print(f"Verdict:  {'correct' if result['correct'] else 'WRONG'}: flagged {', '.join(result['flagged']) or 'nobody'}"
              f" (victim {result['victim']})")
    failures = []
    if not result["correct"]:
        failures.append("the verdict did not land on the victim alone")
    if args.min_rate and (result["events_per_second"] or 0) < args.min_rate:
        failures.append(f"{result['events_per_second']} events/s < {args.min_rate}")
    if args.max_memory_mb and result["peak_rss_mb"] and result["peak_rss_mb"] > args.max_memory_mb:
        failures.append(f"peak memory {result['peak_rss_mb']} MB > {args.max_memory_mb} MB")
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    return 1 if failures else 0


def _cmd_demo(args: argparse.Namespace) -> int:
    """Generate a synthetic incident and triage it: the 30 second tour."""
    out = Path(args.out)
    generate(args.scenario, args.seed, out, message_trace=True, snapshot=True, web=True, posture=True)
    print(f"Generated a synthetic '{args.scenario}' incident in {out / 'evidence'}")
    args.evidence = str(out / "evidence")
    args.ip_context = str(out / "ground_truth.json")
    args.ip_db = None
    args.domain = None
    args.out = str(out / "report")
    return _cmd_triage(args)


def _cmd_generate(args: argparse.Namespace) -> int:
    truth = generate(args.scenario, args.seed, Path(args.out), ual_format=args.ual_format, endpoint=args.endpoint,
                     randomize=args.randomize, message_trace=args.message_trace, snapshot=args.snapshot,
                     posture=args.posture)
    counts = truth["counts"]
    if "google_login" in counts:
        what = f"{counts['google_login']} Google login and {counts['google_audit']} account and token records."
    else:
        what = f"{counts['entra_signin']} sign-ins, {counts['entra_audit']} audit, {counts['ual']} UAL records."
    print(f"Wrote {args.scenario} (seed {args.seed}) to {args.out}: {what}")
    return 0


START = """A detective for hacked email. It runs on this computer, and nothing about your case leaves it.

start here:
  case-zero                    open the app in your browser, no typing needed
  case-zero demo               watch it solve a made-up break-in
  case-zero email FILE         is this email real?
  case-zero recall             money already sent? what to tell the bank
  case-zero guide              somebody may be in our email: step by step
  case-zero autopilot setup    check every day or week by itself
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="case-zero", description=START, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     epilog="Add --help after any command to see what it takes.")
    parser.add_argument("--version", action="version", version=f"case-zero {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND", title="every command")

    ingest_cmd = commands.add_parser("ingest", help="Parse an evidence folder into normalized events.")
    ingest_cmd.add_argument("evidence", help="Folder or .zip with UAL, Entra sign-in and Entra audit exports.")
    ingest_cmd.add_argument("--out", help="Write normalized events as NDJSON to this file.")
    ingest_cmd.add_argument("--json", action="store_true", help="Print the full report as JSON.")
    ingest_cmd.add_argument("--max-issues", type=int, default=50, help="Issues to show (default 50).")
    ingest_cmd.set_defaults(func=_cmd_ingest)

    triage_cmd = commands.add_parser("triage", help="Answer the first-hour questions and write the incident report.")
    triage_cmd.add_argument("evidence", help="Folder or .zip with UAL, Entra sign-in and Entra audit exports.")
    triage_cmd.add_argument("--out", default="case-zero-report", help="Output folder for report.html, case.json and the exports.")
    triage_cmd.add_argument("--ip-db", help="Offline iptoasn.com TSV (ip2asn-combined.tsv) for ASN and hosting lookups.")
    triage_cmd.add_argument("--ip-context", help="JSON file of known IP context, keyed by IP.")
    triage_cmd.add_argument("--domain", action="append", help="Tenant email domain (repeatable). Inferred when omitted.")
    triage_cmd.add_argument("--allow", help="Allowlist TOML of known networks, planned travel and sanctioned automation.")
    triage_cmd.add_argument("--intel", action="append", help="Attacker-infrastructure feed from 'case-zero intel export' "
                                                         "(repeatable).")
    triage_cmd.add_argument("--checks", action="append", help="Folder or file of your own checks in TOML (repeatable). "
                                                          "Test them with 'case-zero checks test'.")
    triage_cmd.add_argument("--sigma", action="append", help="Folder or file of Sigma rules in YAML (repeatable). Rules "
                                                         "Case Zero can't run exactly are refused by name; see "
                                                         "'case-zero sigma check'.")
    triage_cmd.add_argument("--strict", action="store_true",
                            help="Exit codes for scripts: 3 when the evidence is questionable or tampered "
                                 "with, 1 when an account is compromised or likely, 0 otherwise.")
    triage_cmd.add_argument("--previous", help="An earlier case.json for this tenant: adds a 'Since last run' section.")
    triage_cmd.set_defaults(func=_cmd_triage)

    collect_cmd = commands.add_parser("collect", help="Pull the logs from Microsoft Graph (read-only, device code sign-in).")
    collect_cmd.add_argument("--platform", choices=("microsoft365", "google", "okta"), default="microsoft365",
                             help="microsoft365 (device code sign-in), google (Reports API, token from "
                                  "CASEZERO_GOOGLE_TOKEN) or okta (System Log, token from CASEZERO_OKTA_TOKEN).")
    collect_cmd.add_argument("--org", help="Okta org URL for --platform okta, e.g. https://acme.okta.com.")
    collect_cmd.add_argument("--tenant", help="Microsoft 365 tenant ID or primary domain, e.g. contoso.onmicrosoft.com.")
    collect_cmd.add_argument("--days", type=int, default=30, help="How far back to collect (1-180, default 30).")
    collect_cmd.add_argument("--user", action="append", help="Limit to these UPNs (repeatable). Default: every user.")
    collect_cmd.add_argument("--out", default="case-zero-collection", help="Output folder.")
    collect_cmd.add_argument("--client-id", default=DEFAULT_CLIENT_ID, help="Public client app ID to sign in with.")
    collect_cmd.add_argument("--triage", action="store_true", help="Triage the collected logs straight away.")
    collect_cmd.add_argument("--ip-db", help="Offline iptoasn TSV used when --triage is set.")
    collect_cmd.add_argument("--allow", help="Allowlist TOML used when --triage is set.")
    collect_cmd.set_defaults(func=_cmd_collect)

    clocks_cmd = commands.add_parser("clocks", help="Every notification deadline (GDPR, NIS2, DORA, SEC, NYDFS, HIPAA) "
                                                    "and a fact sheet filled from the case.")
    clocks_cmd.add_argument("report", help="Report folder written by triage (holds case.json).")
    clocks_cmd.add_argument("--aware", required=True, help="When the organization became aware, e.g. 2026-12-13T09:00Z.")
    clocks_cmd.add_argument("--determined", help="When it determined the incident was material (SEC) or a cybersecurity "
                                                 "incident (NYDFS).")
    clocks_cmd.add_argument("--classified", help="When it classified the incident as major (DORA). Default: --aware.")
    clocks_cmd.add_argument("--extortion-paid", help="When an extortion payment was made (NYDFS).")
    clocks_cmd.add_argument("--regimes", default="gdpr,nis2", help="Comma-separated: gdpr, uk_gdpr, nis2, dora, sec, nydfs, hipaa.")
    clocks_cmd.add_argument("--tz", default="UTC", help="Time zone for times without an offset and for the output: UTC, "
                                                        "+01:00 or an IANA name such as Europe/Paris.")
    clocks_cmd.add_argument("--holiday", action="append", help="A public holiday (YYYY-MM-DD) for DORA's next-working-day "
                                                               "rule (repeatable). Weekends always count.")
    clocks_cmd.add_argument("--dora-strict", action="store_true", help="No weekend extension for DORA initial and "
                                                                       "intermediate reports (credit institutions, CCPs, "
                                                                       "trading venues, NIS2 entities).")
    clocks_cmd.add_argument("--now", help="Count time left from this moment instead of now.")
    clocks_cmd.add_argument("--json", action="store_true", help="Print the result as JSON.")
    clocks_cmd.set_defaults(func=_cmd_clocks)

    review_cmd = commands.add_parser("review", help="Draft the post-incident review: timeline, root cause, ATT&CK, "
                                                    "NIST CSF 2.0 outcomes.")
    review_cmd.add_argument("report", help="Report folder written by triage.")
    review_cmd.add_argument("--aware", help="When the organization became aware (default: from clocks.json).")
    review_cmd.add_argument("--tz", default="UTC", help="Time zone for --aware without an offset.")
    review_cmd.add_argument("--verify", help="verify.json from case-zero verify, for the recovery outcomes.")
    review_cmd.set_defaults(func=_cmd_review)

    posture_cmd = commands.add_parser("posture", help="Check the tenant's settings against the controls that stop BEC, "
                                                      "before or after an incident (reads collect's TenantConfiguration).")
    posture_cmd.add_argument("evidence", help="Evidence folder or .zip with TenantConfiguration/, or that folder itself.")
    posture_cmd.add_argument("--json", action="store_true", help="Print the checks as JSON.")
    posture_cmd.set_defaults(func=_cmd_posture)

    doctor_cmd = commands.add_parser("doctor", help="Check what an evidence folder or ZIP covers before triage.")
    doctor_cmd.add_argument("evidence", help="Evidence folder or .zip archive.")
    doctor_cmd.add_argument("--json", action="store_true", help="Print the coverage as JSON.")
    doctor_cmd.set_defaults(func=_cmd_doctor)

    journal_cmd = commands.add_parser("journal", help="The case journal: who did and decided what, hash-chained so "
                                                      "later edits show.")
    journal_sub = journal_cmd.add_subparsers(dest="journal_command", required=True)
    journal_add = journal_sub.add_parser("add", help="Append an entry.")
    journal_add.add_argument("folder", help="The folder triage wrote (with case.json).")
    journal_add.add_argument("text", nargs="+", help="What happened, in one line.")
    journal_add.add_argument("--by", required=True, help="Who did it.")
    journal_add.add_argument("--kind", default="note", choices=("note", "action", "decision", "handoff", "evidence"))
    journal_add.set_defaults(func=_cmd_journal)
    journal_merge = journal_sub.add_parser("merge", help="Bring in another copy's entries after the shared history.")
    journal_merge.add_argument("folder", help="The folder whose journal receives the entries.")
    journal_merge.add_argument("other", help="Another copy of the report folder, with its own journal.jsonl.")
    journal_merge.set_defaults(func=_cmd_journal)
    for name, text in (("show", "Print the entries and check the chain."), ("verify", "Check the chain only.")):
        sub = journal_sub.add_parser(name, help=text)
        sub.add_argument("folder", help="The folder triage wrote (with case.json).")
        sub.set_defaults(func=_cmd_journal)

    bundle_cmd = commands.add_parser("bundle", help="Write a chain-of-custody record for a report folder, or check one.")
    bundle_cmd.add_argument("folder", help="The folder triage wrote (with case.json).")
    bundle_cmd.add_argument("--evidence", help="The evidence folder or ZIP, to re-hash every file against case.json.")
    bundle_cmd.add_argument("--operator", help="Name of the person bundling, recorded in custody.json.")
    bundle_cmd.add_argument("--sign-key", help="SSH private key to sign with (ssh-keygen -Y sign).")
    bundle_cmd.add_argument("--verify", action="store_true", help="Check an existing bundle instead of writing one.")
    bundle_cmd.add_argument("--signers", help="allowed_signers file with the key you trust (default: the bundle's own).")
    bundle_cmd.set_defaults(func=_cmd_bundle)
    contain_cmd = commands.add_parser("contain", help="Write reviewed, dry-run-first containment scripts for each compromised account.")
    contain_cmd.add_argument("case", help="The folder triage wrote, or its case.json.")
    contain_cmd.add_argument("--out", help="Output folder (default: contain/ next to case.json).")
    contain_cmd.set_defaults(func=_cmd_contain)
    app_cmd = commands.add_parser("app", help="Open the local app in your browser: check, triage, contain and draft, no terminal needed.")
    app_cmd.add_argument("--cases", default="case-zero-cases", help="Folder that keeps the cases (default case-zero-cases).")
    app_cmd.add_argument("--port", type=int, default=0, help="Port on 127.0.0.1 (default: a free one).")
    app_cmd.add_argument("--no-browser", action="store_true", help="Print the link instead of opening the browser.")
    app_cmd.set_defaults(func=_cmd_app)
    version_cmd = commands.add_parser("version", help="Show the version, the build's commit and how to verify the download.")
    version_cmd.set_defaults(func=_cmd_version)

    checks_cmd = commands.add_parser("checks", help="Your own checks as TOML: list them, or test them against their examples.")
    checks_sub = checks_cmd.add_subparsers(dest="checks_command", required=True)
    for name, text in (("test", "Run every check against the examples in its expect blocks."),
                       ("list", "List the checks and what they look at.")):
        sub = checks_sub.add_parser(name, help=text)
        sub.add_argument("paths", nargs="+", help="Check files or folders of *.toml files.")
        sub.set_defaults(func=_cmd_checks)

    sigma_cmd = commands.add_parser("sigma", help="Sigma rules: see which ones Case Zero runs and which it refuses, and why.")
    sigma_sub = sigma_cmd.add_subparsers(dest="sigma_command", required=True)
    sigma_check = sigma_sub.add_parser("check", help="Compile every rule; list the ones that run and the ones refused.")
    sigma_check.add_argument("paths", nargs="+", help="Sigma rule files or folders of *.yml files.")
    sigma_check.add_argument("--json", action="store_true", help="Print the result as JSON.")
    sigma_check.add_argument("--quiet", action="store_true", help="Only print the totals and the reasons for refusals.")
    sigma_check.add_argument("--strict", action="store_true", help="Exit 1 if any rule is refused for its syntax, rather than "
                                                               "for a log source or fields Case Zero doesn't read.")
    sigma_check.set_defaults(func=_cmd_sigma)

    intel_cmd = commands.add_parser("intel", help="Export attacker infrastructure from cases, to use with triage --intel.")
    intel_sub = intel_cmd.add_subparsers(dest="intel_command", required=True)
    intel_export = intel_sub.add_parser("export", help="Write a feed of attacker IPs, hosts, senders and domains.")
    intel_export.add_argument("cases", nargs="+", help="Report folders or case.json files.")
    intel_export.add_argument("--out", default="intel.csv", help="Output CSV (default intel.csv).")
    intel_export.add_argument("--label", help="Name to record as the source case (default: the case fingerprint).")
    intel_export.set_defaults(func=_cmd_intel)
    decide_cmd = commands.add_parser("decide", help="Mark a finding as expected, with a reason, and re-triage.")
    decide_cmd.add_argument("folder", help="The folder triage wrote.")
    decide_cmd.add_argument("--list", action="store_true", help="List the findings you can decide on, numbered.")
    decide_cmd.add_argument("--finding", type=int, help="Number of the finding from --list.")
    decide_cmd.add_argument("--reason", help="Why it is expected, e.g. 'Owner's new phone on home broadband'.")
    decide_cmd.add_argument("--by", help="Who is making the decision.")
    decide_cmd.add_argument("--expires", help="Last day the decision covers, e.g. 2026-12-31.")
    decide_cmd.add_argument("--force", action="store_true", help="Allow suppressing a high-severity post-access finding.")
    decide_cmd.add_argument("--evidence", help="The evidence folder or ZIP, to re-triage with the decision applied.")
    decide_cmd.add_argument("--allow", help="Your own allowlist, kept alongside the decisions.")
    decide_cmd.add_argument("--ip-context", help="IP context JSON used for the original triage.")
    decide_cmd.set_defaults(func=_cmd_decide)
    letters_cmd = commands.add_parser("letters", help="Draft (never send) warnings to partners and staff and an incident summary.")
    letters_cmd.add_argument("case", help="The folder triage wrote, or its case.json.")
    letters_cmd.add_argument("--org", help="Your organisation's name as it should appear in the letters.")
    letters_cmd.add_argument("--contact", help="How people should reach you, e.g. a name and a phone number they know.")
    letters_cmd.add_argument("--out", help="Output folder (default: letters/ next to case.json).")
    letters_cmd.add_argument("--lang", choices=("en", "fr", "es", "de"), default="en",
                             help="Language of the partner and staff letters (the insurer summary stays in English).")
    letters_cmd.set_defaults(func=_cmd_letters)
    watch_cmd = commands.add_parser("watch", help="One scheduled pass over many tenants: triage, compare, alert on change.")
    watch_cmd.add_argument("config", help="watch.json listing the tenants, the state folder and an optional webhook.")
    watch_cmd.add_argument("--schedule", type=int, metavar="MINUTES",
                           help="Print the Task Scheduler and cron lines to run it every MINUTES, and exit.")
    watch_cmd.set_defaults(func=_cmd_watch)
    verify_cmd = commands.add_parser("verify", help="Check a closed case against logs collected after the cleanup.")
    verify_cmd.add_argument("case", help="case.json from the original triage.")
    verify_cmd.add_argument("evidence", help="Folder or .zip with logs exported after remediation.")
    verify_cmd.add_argument("--out", default="case-zero-verify", help="Output folder for verify.html and verify.json.")
    verify_cmd.set_defaults(func=_cmd_verify)

    data_cmd = commands.add_parser("dataset", help="Build or verify the synthetic BEC dataset.")
    data_cmd.add_argument("--out", required=True, help="Dataset folder.")
    data_cmd.add_argument("--seeds", type=int, default=5, help="Seeds per scenario (default 5).")
    data_cmd.add_argument("--verify", action="store_true", help="Check an existing dataset against its manifest.")
    data_cmd.add_argument("--edition", choices=("v1", "v2"), default="v1",
                          help="v1: the original four scenarios with fixed attacker values. v2: every scenario, "
                               "with attacker infrastructure, tooling, timing and naming redrawn per seed.")
    data_cmd.set_defaults(func=_cmd_dataset)

    eval_cmd = commands.add_parser("evaluate", help="Grade the detection pack on held-out synthetic incidents.")
    eval_cmd.add_argument("--seeds", default="1001-1100", help="Seed range or list, e.g. 1001-1100 or 5,9,12.")
    eval_cmd.add_argument("--fixed", action="store_true", help="Use the fixed attacker values the tests use.")
    eval_cmd.add_argument("--noise", action="store_true", help="Add the benign mess of a real tenant: carrier IP churn, "
                                                               "VPN, travel, shared mailboxes, service accounts, resets.")
    eval_cmd.add_argument("--evasive", action="store_true",
                          help="Replay every attack as a careful attacker would: residential proxies in the victim's "
                               "country, the victim's own browser, plausible rule names, business hours.")
    eval_cmd.add_argument("--out", help="Write the scoreboard as Markdown, plus a .json beside it.")
    eval_cmd.add_argument("--min-detection", type=float, default=0.0, help="Fail below this victim detection rate (0-1).")
    eval_cmd.add_argument("--min-precision", type=float, default=0.0, help="Fail below this finding precision (0-1).")
    eval_cmd.add_argument("--min-indicator-recall", type=float, default=0.0,
                          help="Fail below this share of true attacker IPs found (0-1).")
    eval_cmd.add_argument("--max-calibration-error", type=float,
                          help="Fail above this expected calibration error of finding confidence (0-1).")
    eval_cmd.add_argument("--max-false-accounts", type=int, help="Fail above this many innocent accounts flagged.")
    eval_cmd.set_defaults(func=_cmd_evaluate)

    mcp_cmd = commands.add_parser("mcp", help="Serve triaged cases to an AI assistant over MCP (stdio, read-only).")
    mcp_cmd.add_argument("cases", nargs="+", help="Report folders or case.json files from 'case-zero triage'.")
    mcp_cmd.set_defaults(func=_cmd_mcp)

    ask_cmd = commands.add_parser("ask", help="Ask a local model about a case; every citation is checked.")
    ask_cmd.add_argument("case", help="Report folder or case.json from 'case-zero triage'.")
    ask_cmd.add_argument("question", nargs="?", help="Your question, in quotes.")
    ask_cmd.add_argument("--model", required=True, help="Model name on the server, e.g. llama3.1 or qwen2.5.")
    ask_cmd.add_argument("--endpoint", default="http://127.0.0.1:11434/v1",
                         help="OpenAI-compatible API base URL (default: Ollama on this machine).")
    ask_cmd.add_argument("--allow-remote", action="store_true",
                         help="Allow an endpoint that isn't this machine. Sends case evidence to it.")
    ask_cmd.add_argument("--api-key-env", help="Name of an environment variable that holds the API key, if any.")
    ask_cmd.add_argument("--draft", choices=("executive", "customer"),
                         help="Draft an executive summary or a customer explanation instead of answering a question.")
    ask_cmd.add_argument("--out", help="Also write the checked answer or draft to this file.")
    ask_cmd.set_defaults(func=_cmd_ask)

    email_cmd = commands.add_parser("email", help="Is this email real? Check one message, or a whole folder of them.")
    email_cmd.add_argument("message", help="The saved message (.eml), a folder of them, an .mbox from Gmail or Thunderbird, or - to paste text. Nothing in it is opened or fetched.")
    email_cmd.add_argument("--known", action="append", metavar="DOMAIN", help="A domain you really deal with, to spot imitations of it. Repeatable.")
    email_cmd.add_argument("--json", action="store_true", help="Print the full result as JSON.")
    email_cmd.set_defaults(func=_cmd_email)

    explain_cmd = commands.add_parser("explain", help="What happened and what to do now, in plain English, from a finished report.")
    explain_cmd.add_argument("report", help="The report folder, or its case.json.")
    explain_cmd.set_defaults(func=_cmd_explain)

    recall_cmd = commands.add_parser("recall", help="Money already sent? What to tell the bank and the police, and how long is left.")
    for key, question in (("amount", "How much was sent, such as 48200.00."), ("sent", "When, as 2026-11-12T14:30."),
                          ("payer", "Your name or company, as the bank knows it."), ("payer-bank", "Your bank."),
                          ("payee", "The name on the account it went to."), ("payee-bank", "Their bank."),
                          ("payee-country", "The country of their bank."), ("reference", "The payment reference.")):
        recall_cmd.add_argument(f"--{key}", help=question)
    recall_cmd.add_argument("--currency", default="USD", help="Three-letter code (default USD).")
    recall_cmd.add_argument("--timezone", help="Time zone of --sent, such as America/New_York or -05:00 (default UTC).")
    recall_cmd.add_argument("--country", default="us", choices=("us", "ca", "uk", "au", "other"), help="Where you are, for the police report.")
    recall_cmd.add_argument("--case", help="A report folder, to add what the logs prove.")
    recall_cmd.add_argument("--out", default="recall", help="Folder to write to (default: recall).")
    recall_cmd.set_defaults(func=_cmd_recall)

    auto_cmd = commands.add_parser("autopilot", help="A daily or weekly check that runs by itself and leaves one plain page to read.")
    auto_sub = auto_cmd.add_subparsers(dest="autopilot_action", required=True)
    auto_setup = auto_sub.add_parser("setup", help="Choose the log folder and the time. Shows the task first; adds it only with --apply.")
    auto_setup.add_argument("evidence", help="The folder your log export writes to.")
    auto_setup.add_argument("--every", choices=("day", "week"), default="day")
    auto_setup.add_argument("--at", default="07:00", help="Time of day on this computer (default 07:00).")
    auto_setup.add_argument("--on", choices=("mon", "tue", "wed", "thu", "fri", "sat", "sun"), default="mon", help="Day for --every week.")
    auto_setup.add_argument("--name", default="My organization", help="What to call it in the digest.")
    auto_setup.add_argument("--apply", action="store_true", help="Add the scheduled task to this computer.")
    for sub in (auto_setup, auto_sub.add_parser("run", help="Run the check once now and write the digest."),
                auto_sub.add_parser("remove", help="Take the scheduled task out again.")):
        sub.add_argument("--home", default="~/case-zero-autopilot", help="Where settings, reports and the digest live.")
        sub.set_defaults(func=_cmd_autopilot)

    spot_cmd = commands.add_parser("spot", help="Spot the hacker: a one-minute practice case, the same for everyone each day.")
    spot_cmd.add_argument("--date", help="Play another day's case, such as 2027-01-05.")
    spot_cmd.set_defaults(func=_cmd_spot)

    card_cmd = commands.add_parser("scorecard", help="How good is it with half the logs, or on incidents you have already closed?")
    card_cmd.add_argument("--labels", help="Your own incidents: a CSV with the columns evidence and compromised (addresses, ';' between).")
    card_cmd.add_argument("--ip-db", help="Offline IP database, as for triage.")
    card_cmd.add_argument("--seeds", default="1001-1010", help="Seeds for the made-up incidents (default 1001-1010).")
    card_cmd.add_argument("--out", help="Also write the table here (.md), with a .json beside it.")
    card_cmd.set_defaults(func=_cmd_scorecard)

    guide_cmd = commands.add_parser("guide", help="Step-by-step walkthrough for non-specialists: check, triage, next steps.")
    guide_cmd.add_argument("evidence", nargs="?", help="Folder or .zip of exports, or 'demo'. Asked for when omitted.")
    guide_cmd.add_argument("--out", default="case-zero-report", help="Output folder for the report.")
    guide_cmd.add_argument("--yes", action="store_true", help="Don't ask: carry on past gaps and don't open a browser.")
    guide_cmd.set_defaults(func=_cmd_guide)

    diff_cmd = commands.add_parser("diff", help="What changed between two triages of the same tenant.")
    diff_cmd.add_argument("old", help="The earlier case.json.")
    diff_cmd.add_argument("new", help="The later case.json.")
    diff_cmd.add_argument("--json", action="store_true", help="Print JSON instead of Markdown.")
    diff_cmd.add_argument("--out", help="Also write the output to this file.")
    diff_cmd.set_defaults(func=_cmd_diff)

    sweep_cmd = commands.add_parser("sweep", help="Triage every tenant under a folder (one evidence folder or ZIP each).")
    sweep_cmd.add_argument("folder", help="Folder with one evidence folder or .zip per tenant.")
    sweep_cmd.add_argument("--out", default="case-zero-sweep", help="Output folder for the portfolio and each report.")
    sweep_cmd.add_argument("--workers", type=int, help="Tenants triaged in parallel (default: CPU count, max 16).")
    sweep_cmd.add_argument("--ip-db", help="Offline IP-to-ASN database (CSV) used for every tenant.")
    sweep_cmd.set_defaults(func=_cmd_sweep)

    bench_cmd = commands.add_parser("bench", help="Time triage on a tenant-sized synthetic month (default 1,000 mailboxes).")
    bench_cmd.add_argument("--seats", type=int, default=1000, help="Mailboxes in the tenant (8-20000).")
    bench_cmd.add_argument("--seed", type=int, default=1)
    bench_cmd.add_argument("--out", help="Keep the generated tenant here (default: a temporary folder, deleted after).")
    bench_cmd.add_argument("--json", action="store_true", help="Print the measurements as JSON.")
    bench_cmd.add_argument("--min-rate", type=int, default=0, help="Fail below this many events per second.")
    bench_cmd.add_argument("--max-memory-mb", type=int, default=0, help="Fail above this peak memory.")
    bench_cmd.set_defaults(func=_cmd_bench)

    demo_cmd = commands.add_parser("demo", help="Generate a synthetic incident and write its report.")
    demo_cmd.add_argument("--scenario", choices=[s for s in SCENARIOS if s != "clean"], default="aitm")
    demo_cmd.add_argument("--seed", type=int, default=7)
    demo_cmd.add_argument("--out", default="case-zero-demo")
    demo_cmd.set_defaults(func=_cmd_demo)

    gen_cmd = commands.add_parser("generate", help="Write a synthetic tenant with a labeled attack.")
    gen_cmd.add_argument("--scenario", choices=SCENARIOS, required=True)
    gen_cmd.add_argument("--seed", type=int, default=1)
    gen_cmd.add_argument("--out", required=True, help="Output folder (evidence/ and ground_truth.json).")
    gen_cmd.add_argument("--ual-format", choices=("json", "csv"), default="json")
    gen_cmd.add_argument("--endpoint", choices=("benign", "ransomware"), help="Also write a Hayabusa timeline.")
    gen_cmd.add_argument("--message-trace", action="store_true", help="Also write a message trace export.")
    gen_cmd.add_argument("--snapshot", action="store_true", help="Also write inbox rule and mailbox exports.")
    gen_cmd.add_argument("--posture", action="store_true", help="Also write the tenant's security settings (TenantConfiguration/).")
    gen_cmd.add_argument("--randomize", action="store_true", help="Redraw the attacker's infrastructure, tooling, timing and naming.")
    gen_cmd.set_defaults(func=_cmd_generate)
    return parser


def main(argv: list[str] | None = None) -> int:
    if argv is None and len(sys.argv) == 1:
        # Double-clicking the download lands here. A person gets the app; a script gets the list of commands.
        person = sys.stdin is not None and sys.stdin.isatty()
        argv = ["app", "--cases", str(Path.home() / "case-zero-cases")] if person else ["--help"]
    args = build_parser().parse_args(argv)
    # Log content reaches the terminal in verdicts and errors. Nothing written through these can carry an
    # escape sequence, a direction override or an invisible character.
    stdout, stderr = sys.stdout, sys.stderr
    if not isinstance(stdout, SafeStream):
        sys.stdout, sys.stderr = SafeStream(stdout), SafeStream(stderr)
    try:
        return args.func(args)
    finally:
        sys.stdout, sys.stderr = stdout, stderr


if __name__ == "__main__":
    raise SystemExit(main())
