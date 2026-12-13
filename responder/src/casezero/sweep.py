"""Triage many tenants in one run and rank them by urgency.

An MSP or a small IR team looks after dozens of tenants. ``case-zero sweep``
takes a folder holding one evidence folder or ZIP per tenant, triages each
in its own process, writes every tenant's full report beside the others,
and writes a portfolio page that puts the tenants needing action first.
One unreadable export is reported as failed and never stops the sweep.
"""

from __future__ import annotations

import csv
import io
import json
import os
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

URGENCY = ("confirmed", "likely", "failed", "possible", "no_evidence")
MAX_TENANTS = 1000
SHORT = {"confirmed": "Compromised", "likely": "Likely", "possible": "Worth a look", "no_evidence": "No evidence",
         "failed": "Failed"}


@dataclass(frozen=True)
class Tenant:
    name: str
    evidence: Path
    ip_context: Path | None


def discover(folder: Path) -> list[Tenant]:
    """One tenant per child folder or ZIP. A child holding ``evidence/`` uses it (and its ground_truth.json)."""
    if not folder.is_dir():
        raise NotADirectoryError(f"{folder} is not a folder.")
    tenants = []
    for child in sorted(folder.iterdir()):
        if child.is_symlink() or child.name.startswith("."):
            continue
        if child.is_file() and child.suffix.lower() == ".zip":
            tenants.append(Tenant(child.stem, child, None))
        elif child.is_dir():
            inner = child / "evidence"
            truth = child / "ground_truth.json"
            context = child / "ip-context.json"
            tenants.append(Tenant(child.name, inner if inner.is_dir() else child,
                                  context if context.is_file() else truth if truth.is_file() else None))
    if len(tenants) > MAX_TENANTS:
        raise ValueError(f"{len(tenants)} tenants; the limit is {MAX_TENANTS}.")
    return tenants


def triage_one(tenant: Tenant, out: Path, ip_db: str | None = None) -> dict[str, Any]:
    """Triage one tenant into ``out/<name>/`` and return its portfolio row. Never raises."""
    from casezero import exports
    from casezero.report import render
    from casezero.triage import TriageInput, run

    target = out / _safe(tenant.name)
    row: dict[str, Any] = {"tenant": tenant.name, "folder": target.name}
    try:
        case = run(TriageInput(evidence=tenant.evidence, ip_context=tenant.ip_context,
                               ip_db=Path(ip_db) if ip_db else None))
    except Exception as exc:  # noqa: BLE001 - one bad export must not stop the sweep
        return {**row, "verdict": "failed", "verdict_text": "Could not triage", "error": f"{type(exc).__name__}: {exc}"[:500]}
    target.mkdir(parents=True, exist_ok=True)
    (target / "case.json").write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (target / "report.html").write_text(render(case), encoding="utf-8")
    exports.write_all(case, target)
    at_risk = [a for a in case["accounts"] if a["verdict"] in ("confirmed", "likely", "possible")]
    footholds = sum(len(a["answers"]["persistence"].get("items", [])) for a in at_risk)
    gaps = [c["check"] for c in case["coverage"]["checks"] if c["status"] == "missing"]
    warnings = [c["check"] for c in case["coverage"]["checks"] if c["status"] == "warn"]
    return {
        **row,
        "verdict": case["verdict"],
        "verdict_text": case["verdict_text"],
        "accounts": [{"user": a["user"], "verdict": a["verdict"]} for a in at_risk],
        "footholds": footholds,
        "people_to_warn": len(case["notify"]["people"]),
        "missing_sources": gaps,
        "coverage_warnings": warnings,
        "events": case["scope"]["events"],
        "first_event": case["scope"]["first_event"],
        "last_event": case["scope"]["last_event"],
        "case_sha256": case["case_sha256"],
        "root_cause": (case.get("posture") or {}).get("root_cause"),
    }


def _safe(name: str) -> str:
    cleaned = "".join(c if c.isalnum() or c in "-_." else "_" for c in name).strip("._")
    return cleaned or "tenant"


def sweep(folder: Path, out: Path, workers: int | None = None, ip_db: str | None = None,
          progress=print) -> dict[str, Any]:
    tenants = discover(folder)
    names = [_safe(t.name) for t in tenants]
    if len(set(names)) != len(names):
        raise ValueError("Two tenants map to the same output folder name; rename one of them.")
    out.mkdir(parents=True, exist_ok=True)
    workers = max(1, min(workers or (os.cpu_count() or 1), 16, len(tenants) or 1))
    rows: list[dict[str, Any]] = []
    if workers == 1:
        for tenant in tenants:
            rows.append(triage_one(tenant, out, ip_db))
            progress(f"  {tenant.name}: {rows[-1]['verdict_text']}")
    else:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(triage_one, tenant, out, ip_db) for tenant in tenants]
            for tenant, future in zip(tenants, futures):
                rows.append(future.result())
                progress(f"  {tenant.name}: {rows[-1]['verdict_text']}")
    rows.sort(key=lambda r: (URGENCY.index(r["verdict"]), -len(r.get("accounts", [])), r["tenant"]))
    counts = {verdict: sum(r["verdict"] == verdict for r in rows) for verdict in URGENCY}
    portfolio = {"tenants": rows, "counts": counts, "attention": counts["confirmed"] + counts["likely"] + counts["failed"]}
    (out / "portfolio.json").write_text(json.dumps(portfolio, indent=2) + "\n", encoding="utf-8")
    (out / "portfolio.csv").write_text(portfolio_csv(rows), encoding="utf-8", newline="")
    (out / "index.html").write_text(render_portfolio(portfolio), encoding="utf-8")
    return portfolio


def portfolio_csv(rows: list[dict[str, Any]]) -> str:
    from casezero.exports import _cell

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(["tenant", "verdict", "accounts_at_risk", "footholds", "people_to_warn", "missing_sources",
                     "coverage_warnings", "events", "first_event", "last_event", "report", "error", "root_cause"])
    for r in rows:
        writer.writerow([_cell(v) for v in (
            r["tenant"], r["verdict"], "; ".join(f"{a['user']} ({a['verdict']})" for a in r.get("accounts", [])),
            r.get("footholds", ""), r.get("people_to_warn", ""), "; ".join(r.get("missing_sources", [])),
            "; ".join(r.get("coverage_warnings", [])), r.get("events", ""), r.get("first_event", ""),
            r.get("last_event", ""), f"{r['folder']}/report.html" if r["verdict"] != "failed" else "", r.get("error", ""),
            r.get("root_cause") or "")])
    return buffer.getvalue()


def render_portfolio(portfolio: dict[str, Any]) -> str:
    from casezero.report import _head, _script, _verdict_class, e

    rows = []
    for r in portfolio["tenants"]:
        if r["verdict"] == "failed":
            rows.append(f'<tr class="failed"><td><strong>{e(r["tenant"])}</strong></td><td><span class="pill v-red">failed</span></td>'
                        f'<td colspan="5">{e(r.get("error"))}</td><td></td></tr>')
            continue
        accounts = "<br>".join(f'{e(a["user"])} <span class="muted">({e(a["verdict"])})</span>' for a in r["accounts"]) or "&mdash;"
        if r.get("root_cause") and r["accounts"]:
            accounts += f'<div class="muted">Root cause: {e(r["root_cause"])}</div>'
        gaps = ", ".join(r["missing_sources"]) or ("&mdash;" if not r["coverage_warnings"] else "")
        warn = f'<div class="muted">{e(", ".join(r["coverage_warnings"]))}</div>' if r["coverage_warnings"] else ""
        rows.append(
            f'<tr data-text="{e((r["tenant"] + " " + " ".join(a["user"] for a in r["accounts"])).lower())}">'
            f'<td><strong>{e(r["tenant"])}</strong></td>'
            f'<td><span class="pill {_verdict_class(r["verdict"])}" title="{e(r["verdict_text"])}">{e(SHORT[r["verdict"]])}</span></td>'
            f'<td>{accounts}</td><td>{r["footholds"] or "&mdash;"}</td><td>{r["people_to_warn"] or "&mdash;"}</td>'
            f'<td>{e(gaps) if gaps != "&mdash;" else gaps}{warn}</td>'
            f'<td class="muted nowrap">{e((r["first_event"] or "?")[:10])} to {e((r["last_event"] or "?")[:10])}</td>'
            f'<td><a href="{e(r["folder"])}/report.html">Report</a></td></tr>'
        )
    counts = portfolio["counts"]
    tiles = "".join(
        f'<div class="tile {cls}"><div class="n">{counts[key]}</div><div class="muted">{label}</div></div>'
        for key, label, cls in (("confirmed", "compromised", "v-red"), ("likely", "likely compromised", "v-orange"),
                                ("possible", "worth a look", "v-yellow"), ("no_evidence", "no evidence", "v-green"),
                                ("failed", "could not triage", "v-red"))
        if counts[key] or key in ("confirmed", "no_evidence"))
    total = len(portfolio["tenants"])
    lead = (f'{portfolio["attention"]} of {total} tenant(s) need action now.' if portfolio["attention"]
            else f"None of the {total} tenant(s) shows signs of compromise in the evidence provided.")
    return "\n".join([
        _head("Case Zero sweep"),
        '<main>',
        '<header class="top"><div class="brand">CASE//ZERO <span>sweep</span></div>',
        f'<h1>{total} tenant(s)</h1><p class="muted">{e(lead)} Each row links to that tenant\'s full report.</p></header>',
        f'<section><div class="tiles">{tiles}</div></section>',
        '<section><div class="filters"><input id="filter" type="search" placeholder="Filter by tenant or account" '
        'aria-label="Filter tenants"></div>',
        '<table class="grid portfolio"><thead><tr><th>Tenant</th><th>Verdict</th><th>Accounts at risk</th>'
        '<th>Footholds</th><th>People to warn</th><th>Coverage gaps</th><th>Logs</th><th></th></tr></thead><tbody>',
        *rows,
        '</tbody></table></section>',
        '</main>',
        '<style>.tiles{display:flex;gap:12px;flex-wrap:wrap}.tile{flex:1;min-width:140px;border:1px solid var(--line);'
        'border-left:5px solid;border-radius:8px;padding:12px 16px}.tile .n{font-size:28px;font-weight:750}'
        '.tile.v-red{border-left-color:var(--red)}.tile.v-orange{border-left-color:var(--orange)}'
        '.tile.v-yellow{border-left-color:var(--yellow)}.tile.v-green{border-left-color:var(--green)}'
        'main{max-width:1200px}table.portfolio .pill{white-space:nowrap;margin-left:0}.nowrap{white-space:nowrap}'
        '.filters input{width:320px;max-width:100%;padding:6px 10px;border:1px solid var(--line);border-radius:6px;'
        'background:var(--bg);color:var(--ink);font:inherit}tr.failed td{background:var(--bad)}</style>',
        '<script>(function(){var f=document.getElementById("filter");if(!f)return;'
        'var rows=[].slice.call(document.querySelectorAll("table.portfolio tbody tr[data-text]"));'
        'f.addEventListener("input",function(){var q=f.value.toLowerCase();rows.forEach(function(r){'
        'r.hidden=q&&r.dataset.text.indexOf(q)<0;});});})();</script>',
        _script(),
        '</body></html>',
    ])
