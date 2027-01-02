"""On autopilot: a daily or weekly check that runs by itself and leaves one plain page to read.

``setup`` writes a watch file and shows the exact scheduled task it would add. It changes nothing on the computer until
``--apply``. Each run triages whatever the export folder holds, compares it with last time and writes ``digest.html``.

The digest is as loud about silence as about trouble: if no new logs arrived, it says so, because a check that quietly
has nothing to read looks exactly like good news. It never acts on the tenant.
"""

from __future__ import annotations

import html
import json
import re
import subprocess
import sys
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from casezero.safe_text import one_line

MARK = "# case-zero autopilot"
TASK = "Case Zero autopilot"
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
STALE = {"day": timedelta(days=2), "week": timedelta(days=9)}
Run = Callable[..., Any]


class AutopilotError(ValueError):
    pass


def _program() -> list[str]:
    return [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, "-m", "casezero"]


def _quoted(parts: list[str]) -> str:
    for part in parts:
        if re.search(r"[\"'`$%\\!\r\n]" if sys.platform != "win32" else r"[\"%!\r\n]", part):
            raise AutopilotError(f"{part!r} has a character that a scheduled task can't hold safely. Use a plainer folder name.")
    return " ".join(f'"{p}"' for p in parts)


def plan(home: Path, every: str, at: str, on: str = "mon", platform: str | None = None) -> dict[str, Any]:
    """What would be added to the scheduler, in full. Nothing is run here."""
    match = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", at)
    if not match:
        raise AutopilotError(f"{at!r} isn't a time such as 07:00.")
    if every not in STALE or on not in DAYS:
        raise AutopilotError("Choose --every day or week, and --on mon to sun.")
    hour, minute = int(match.group(1)), int(match.group(2))
    command = _quoted([*_program(), "autopilot", "run", "--home", str(home.resolve())])
    if (platform or sys.platform) == "win32":
        when = ["/SC", "DAILY"] if every == "day" else ["/SC", "WEEKLY", "/D", on.upper()]
        argv = ["schtasks", "/Create", "/F", *when, "/ST", f"{hour:02}:{minute:02}", "/TN", TASK, "/TR", command.replace('"', '\\"')]
        return {"kind": "schtasks", "argv": [*argv[:-1], command], "shown": " ".join(a if re.fullmatch(r"[\w/:]+", a) else f'"{a}"' for a in argv)}
    day = "*" if every == "day" else str((DAYS.index(on) + 1) % 7)
    line = f"{minute} {hour} * * {day} {command} {MARK}"
    return {"kind": "crontab", "line": line, "shown": line}


def _crontab(run: Run) -> list[str]:
    try:
        done = run(["crontab", "-l"], capture_output=True, text=True)
    except OSError:
        raise AutopilotError("This computer has no crontab. Add the line above to whatever scheduler it uses.") from None
    return done.stdout.splitlines() if done.returncode == 0 else []


def install(planned: dict[str, Any], run: Run = subprocess.run) -> None:
    if planned["kind"] == "schtasks":
        done = run(planned["argv"], capture_output=True, text=True)
    else:
        lines = [x for x in _crontab(run) if not x.endswith(MARK)] + [planned["line"]]
        done = run(["crontab", "-"], input="\n".join(lines) + "\n", capture_output=True, text=True)
    if done.returncode:
        raise AutopilotError(f"The scheduler refused: {one_line(done.stderr or done.stdout, 200)}")


def remove(run: Run = subprocess.run, platform: str | None = None) -> bool:
    """Take the scheduled task out again. Other scheduled tasks are left as they are."""
    if (platform or sys.platform) == "win32":
        return run(["schtasks", "/Delete", "/F", "/TN", TASK], capture_output=True, text=True).returncode == 0
    before = _crontab(run)
    after = [x for x in before if not x.endswith(MARK)]
    if len(after) == len(before):
        return False
    done = run(["crontab", "-"], input="\n".join(after) + "\n" if after else "", capture_output=True, text=True)
    return done.returncode == 0


def setup(home: Path, evidence: Path, every: str, name: str = "My organization") -> Path:
    """Write the watch file. An existing one is kept: it may have been edited by hand."""
    if not evidence.is_dir():
        raise AutopilotError(f"{evidence} isn't a folder. Give the folder your log export writes to.")
    home.mkdir(parents=True, exist_ok=True)
    path = home / "watch.json"
    if not path.exists():
        path.write_text(json.dumps({"state": "state", "every": every, "tenants": [{"name": name, "evidence": str(evidence.resolve())}]}, indent=2,
                                   ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def run_once(home: Path, now: datetime | None = None, **kw: Any) -> dict[str, Any]:
    from casezero.watch import load, run_once as watch_once

    path = home / "watch.json"
    config = load(path)
    every = json.loads(path.read_text(encoding="utf-8")).get("every", "day")
    summary = watch_once(config, **kw)
    result = digest(summary, config.state, every if every in STALE else "day", now or datetime.now(timezone.utc))
    (home / "digest.html").write_text(page(result), encoding="utf-8")
    (home / "digest.txt").write_text(text(result) + "\n", encoding="utf-8")
    return result


def _when(stamp: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat((stamp or "").replace("Z", "+00:00"))
    except ValueError:
        return None


def digest(summary: dict[str, Any], state: Path, every: str, now: datetime) -> dict[str, Any]:
    from casezero.plain import explain
    from casezero.watch import safe

    rows = []
    for item in summary["tenants"]:
        row: dict[str, Any] = {"name": one_line(item["tenant"], 120), "state": "fine", "headline": "", "new": [], "steps": [], "report": None}
        rows.append(row)
        if item["result"] == "failed":
            row.update(state="broken", headline="This check could not run.", new=[one_line(item.get("error"), 300)],
                       steps=["Open the export folder and check that it holds your log files."])
            continue
        status = json.loads((state / safe(item["tenant"]) / "status.json").read_text(encoding="utf-8"))
        folder = state / safe(item["tenant"]) / "cases" / str(status["case"])
        case = json.loads((folder / "case.json").read_text(encoding="utf-8"))
        told = explain(case)
        row["report"] = str(folder / "report.html")
        last = _when(case["scope"]["last_event"])
        row["logs_to"] = last.strftime("%Y-%m-%d %H:%M UTC") if last else "unknown"
        if case["verdict"] in ("confirmed", "likely", "possible"):
            row.update(state="act" if case["verdict"] != "possible" else "look", headline=told["headline"],
                       steps=[s["do"] for s in told["steps"][:4]], new=[one_line(a["text"], 200) for a in item.get("alerts", [])][:10])
            if item["result"] == "unchanged" or not row["new"]:
                row["note"] = "Nothing new since the last check. These steps are still open unless you have done them."
        else:
            row["headline"] = told["headline"]
            if told["steps"]:  # fraud from outside, with no account taken
                row.update(state="act", steps=[s["do"] for s in told["steps"][:4]], new=[one_line(a["text"], 200) for a in item.get("alerts", [])][:10])
        if not last or now - last > STALE[every]:
            days = (now - last).days if last else None
            row["stale"] = ("No new logs have arrived" + (f" for {days} days" if days else "") + ". Check that your export still runs: "
                            "this page can only speak for the logs it gets.")
            if row["state"] == "fine":
                row["state"] = "blind"
    order = ("act", "broken", "look", "blind", "fine")
    rows.sort(key=lambda r: order.index(r["state"]))
    counts = {s: sum(r["state"] == s for r in rows) for s in order}
    if counts["act"]:
        title = "Act today"
    elif counts["broken"] or counts["blind"]:
        title = "The check can't see everything"
    elif counts["look"]:
        title = "One thing to look at" if counts["look"] == 1 else f"{counts['look']} things to look at"
    else:
        title = "Nothing needs you today"
    return {"title": title, "made": now.strftime("%A %d %B %Y, %H:%M UTC"), "rows": rows, "counts": counts}


LABEL = {"act": "Act today", "broken": "Could not run", "look": "Have a look", "blind": "No new logs", "fine": "All quiet"}


def text(result: dict[str, Any]) -> str:
    lines = [result["title"].upper(), result["made"]]
    for row in result["rows"]:
        lines += ["", f"{row['name']}: {LABEL[row['state']]}", f"  {row['headline']}"]
        lines += [f"  {row[k]}" for k in ("stale", "note") if row.get(k)]
        lines += [f"  New: {n}" for n in row["new"]] + [f"  {i}. {s}" for i, s in enumerate(row["steps"], 1)]
        if row["report"]:
            lines.append(f"  Full report: {row['report']}")
    return "\n".join(lines)


def page(result: dict[str, Any]) -> str:
    from casezero.app import STYLE
    from casezero.report import MARK as LOGO

    def e(value: Any) -> str:
        return html.escape(str(value), quote=True)

    color = {"act": "bad", "broken": "bad", "look": "warn", "blind": "warn", "fine": "ok"}
    cards = []
    for row in result["rows"]:
        steps = "".join(f"<li>{e(s)}</li>" for s in row["steps"])
        new = "".join(f"<li>{e(n)}</li>" for n in row["new"])
        link = f'<p><a href="{e(Path(row["report"]).resolve().as_uri())}">Open the full report</a></p>' if row["report"] else ""
        cards.append(f'<div class="card"><p class="{color[row["state"]]}"><b>{e(LABEL[row["state"]])}</b> &middot; {e(row["name"])}</p><h2>{e(row["headline"])}</h2>'
                     + (f'<p class="warn">{e(row["stale"])}</p>' if row.get("stale") else "") + (f'<p>{e(row["note"])}</p>' if row.get("note") else "")
                     + (f"<p><b>New since last time</b></p><ul>{new}</ul>" if new else "") + (f"<p><b>Do this</b></p><ol>{steps}</ol>" if steps else "")
                     + link + (f'<p class="muted">Logs up to {e(row["logs_to"])}</p>' if row.get("logs_to") else "") + "</div>")
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{e(result["title"])} - Case Zero</title>'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; font-src data:">'
            f'<style>{STYLE}</style></head><body><header>{LOGO}<b>Case Zero</b></header><main><h1>{e(result["title"])}</h1>'
            f'<p class="muted">{e(result["made"])}</p>{"".join(cards)}</main></body></html>')
