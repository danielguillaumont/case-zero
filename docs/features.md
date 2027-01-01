# Case Zero feature guide

Everything Case Zero does, command by command. For the short version, see the [README](../README.md).

**Was this mailbox compromised? Get the answer, the evidence and the report in five minutes, offline.**

Case Zero is a first responder for business email compromise (BEC) on Microsoft 365 and Google Workspace, including tenants that sign in through Okta. Point it at a tenant's audit and sign-in exports and it answers the first-hour questions:

* Was the account taken over?
* How did the attacker get past MFA?
* What did they set up to stay in, and what did they read and send?
* Are they still there?

It goes on to the next questions too: who else got the phishing email, who to call about payments before the money is gone, and which setting would have stopped it. It also tells you which regulators must hear about it, and by when.

Every answer links to the exact log records it rests on. Nothing leaves the machine.

| Measured on every change | |
|---|---|
| Victims caught on held-out incidents: 100 seeds standard, 50 on noisy tenants, 100 against an evasive attacker | **100%** on each, with **0** innocent accounts flagged |
| Finding precision | **99.9%** |
| Same evidence, same case fingerprint | CLI, Windows exe, zipapp and browser |
| Tests, on Linux and Windows | **1,090+** |
| Runtime dependencies | **none** (Python standard library) |

[How it works](architecture.md) · [Threat model](threat-model.md) · [Try it in the browser](https://case-zero-nine.vercel.app) · [Changelog](../CHANGELOG.md)

[![CI](https://github.com/danielguillaumont/case-zero/actions/workflows/ci.yml/badge.svg)](https://github.com/danielguillaumont/case-zero/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/danielguillaumont/case-zero)](https://github.com/danielguillaumont/case-zero/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](../LICENSE)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![Dependencies](https://img.shields.io/badge/runtime%20dependencies-none-brightgreen)
![Runs](https://img.shields.io/badge/runs-offline-informational)

![Case Zero incident report](screenshots/v5-report.png)

Sample reports: [adversary-in-the-middle](sample-reports/aitm.html) · [MFA fatigue](sample-reports/mfa_fatigue.html) · [OAuth consent phishing](sample-reports/oauth_consent.html) · [device code phishing](sample-reports/device_code.html) · [password spray](sample-reports/spray.html) · [app credential persistence](sample-reports/app_persistence.html) · [AiTM spreading to a second account](sample-reports/aitm_spread.html) · [forwarding rule older than the logs](sample-reports/dormant_rule.html) · [Google Workspace AiTM](sample-reports/gws_aitm.html) · [Okta push fatigue](sample-reports/okta_push.html) · [vendor impersonation](sample-reports/vendor_fraud.html) · [rogue device registration](sample-reports/device_registration.html) · [mail-flow backdoor](sample-reports/mailflow_backdoor.html) · [ConsentFix](sample-reports/consentfix.html) · [help desk social engineering](sample-reports/helpdesk_vishing.html) (download and open in a browser).

---

## Why this exists

BEC and the funds-transfer fraud that follows it were 58% of Coalition's 2025 cyber insurance incidents. Most of them hit small businesses whose IT is an MSP technician or a generalist, not a SOC.

When one of those people gets the call, the free tools give them data, not answers:

| Tool | What you get | What you still have to do |
|---|---|---|
| Hawk, Microsoft-Extractor-Suite, Microsoft-Analyzer-Suite | CSV and XLSX per log source | Correlate by hand in Excel, decide if it's bad, write the report |
| CISA Untitled Goose Tool, Sparrow | Raw exports | All of the analysis |
| Huntress, Blumira, Todyl | A verdict and an insurer-grade report | Only works if you were already a paying, monitoring customer before the incident |

Case Zero fills the gap: **post-incident, no agent, no subscription, nothing leaves the machine**, and it works on the tenant nobody was watching.

## Try it in 30 seconds

Download `case-zero.exe` (Windows) or `case-zero.pyz` (anything with Python 3.12+) from [Releases](https://github.com/danielguillaumont/case-zero/releases), then:

```powershell
.\case-zero.exe demo          # or: python case-zero.pyz demo
```

Or install it with a package manager. Each release carries a Python wheel, a Homebrew formula (`case-zero.rb`) and winget manifests (`winget.zip`), all pinned to the release's checksums:

```powershell
pip install https://github.com/danielguillaumont/case-zero/releases/latest/download/case_zero-<version>-py3-none-any.whl
brew install --formula ./case-zero.rb
```

**Verify what you downloaded.** Every release file has a GitHub build provenance attestation tying it to the exact commit and workflow run that built it, a line in `SHA256SUMS`, and an entry in the CycloneDX bill of materials (`sbom.cdx.json`). Case Zero has no runtime dependencies, so the bill of materials is short.

```powershell
gh attestation verify case-zero.exe --repo danielguillaumont/case-zero
.\case-zero.exe version      # prints the commit it was built from
```

Or from source:

```powershell
cd responder
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\case-zero.exe demo
```

That generates a synthetic tenant with an adversary-in-the-middle phishing attack hidden in two weeks of normal activity, triages it and writes `case-zero-demo/report/report.html`:

```text
Verdict: Compromised (confirmed)
  quinn.larsen@northwind-dental.example: Compromised (confirmed)
    first access: 2026-11-11T02:13:00Z from 192.0.2.10 (OfficeHome, user agent 'axios/1.7.7')
    mfa bypass: Adversary-in-the-middle phishing: MFA was satisfied by a stolen session token, so a password reset alone will not remove the attacker.
    persistence: Inbox rule that hides or diverts mail: New-InboxRule '.': moves mail to 'RSS Feeds'; targets payment keywords ...
    still active: Assume yes. Last attacker activity was 2026-11-11T03:48:00Z, 66h before the end of these logs, and no password reset, session revocation or rule removal appears after it.
```

The report is one offline HTML file, usable by keyboard and screen reader: a skip link, labelled controls, visible focus, table headers with scope, and colours that meet WCAG AA contrast in light and dark, all checked by tests. A sticky bar jumps between sections, and its search box (press `/`) filters the attack timeline and the evidence by IP, rule name, subject or account. The timeline filters by account, phase, severity and log, filtered views live in the URL so they can be shared, and dark mode follows your OS.

### Nothing to install: the lab in your browser

The [Case Zero lab](https://case-zero-nine.vercel.app/lab.html) ([source](../site/README.md)) runs the same triage inside a browser tab. Pick a demo incident or drop in your own export, and the report appears beside it. The site loads Case Zero's own Python code on Pyodide, so for the same evidence it writes the same case and the same fingerprint as the command line. CI checks that on every change. The page's security policy blocks every outside connection, so evidence never leaves the tab. Each release attaches the site as `case-zero-site.zip`, so you can run the lab on a machine with no network at all:

```powershell
Expand-Archive case-zero-site.zip site; python -m http.server -d site 8000   # then open http://localhost:8000
```

![The lab: ConsentFix triaged in the browser](screenshots/v17-lab.png)

### No terminal? Use the app

```powershell
case-zero app
```

opens Case Zero in your browser. Pick the export folder or upload the ZIP, see what it covers, run the triage, read the report, then build and download the containment pack, the draft letters and the custody bundle, all from one screen. The app listens on 127.0.0.1 only, every link carries a token made fresh at each start, pages load nothing from the internet, and cases are kept in `case-zero-cases/`.

![Case Zero local app showing a triaged case](screenshots/v9-app.png)

### Not a forensics specialist? Use the guide

```powershell
.\case-zero.exe guide        # asks for the export folder or ZIP, or type 'demo'
```

`case-zero guide` walks through the first hour in five plain steps: find the evidence, check what it covers (each log explained in one line, with what a gap means), work out what happened, open the report, and the next three things to do for the worst account, with the exact commands. Each step prints the command it runs, so the guided run teaches the expert path. `--yes` runs it without questions.

## Use it on a real tenant

**Fastest: collect straight from Microsoft Graph.** Read-only, signs in with a device code (MFA works), no app registration needed:

```powershell
case-zero collect --tenant contoso.onmicrosoft.com --days 30 --triage
```

It pulls Entra sign-ins, Entra audit logs and the Unified Audit Log for the window, plus the tenant's security settings, writes them to `case-zero-collection/evidence`, records counts and endpoints in `collection.json`, and writes the report. Add `--user someone@contoso.com` to scope it to the accounts you suspect. The signed-in account needs Reports Reader or Security Reader, plus an audit role for the Unified Audit Log.

**Or bring your own export:**

1. Export the logs. Any of these work, in any folder layout:
   * **Unified Audit Log:** Microsoft-Extractor-Suite's UAL export (JSON), or a Purview audit search export (CSV).
   * **Entra sign-in logs:** Microsoft-Extractor-Suite or Graph `signIns` JSON (beta adds user agent and ASN), or the Entra portal CSV download.
   * **Entra audit logs:** Microsoft-Extractor-Suite or Graph `directoryAudits` JSON.
   * **Message trace (optional, recommended):** `Get-MessageTraceV2 | Export-Csv`, or the historical search CSV. With it, the report lists every recipient of the attacker's mail.
2. Check what the export covers, then run the triage. Both accept a folder or the `.zip` the export tool produced:

   ```powershell
   case-zero doctor .\evidence.zip
   case-zero triage .\evidence.zip --out .\report
   ```

   `doctor` lists each log source's time span and gaps, flags missing fields such as `MailItemsAccessed`, and names the checks each gap disables. The same table opens every report, and the verdict is qualified when the attacker's activity runs up against the edge of the export or a gap.

3. Optional, for better IP context: download the public-domain `ip2asn-combined.tsv` from iptoasn.com once and add `--ip-db ip2asn-combined.tsv`. Without it, Case Zero uses the ASN and country that the sign-in logs already carry.

Do it soon: Audit Standard keeps logs for 180 days.

## How did they get in, and could it happen again?

Every report now ends with the root cause, from evidence. Each serious finding points at the control that blocks its technique, and when the evidence carries the tenant's settings, Case Zero checks them:

> **Root cause:** Block the device code flow was missing. No enabled Conditional Access policy blocks the device code flow.

`case-zero collect` now also reads the Conditional Access policies, consent settings, authentication methods and security defaults (read-only, `Policy.Read.All`). Each control behind the attack is marked *gap confirmed*, *partly in place* (phishing-resistant MFA for administrators only), *in place* or *check by hand*, with the exact setting to change. Report-only policies don't count, because they block nothing.

The same checks run before anything goes wrong. `case-zero posture` reads the settings alone, lists every gap and exits 1 when one is confirmed, so it can run on a schedule. Details are in [docs/root-cause.md](root-cause.md).

![v18: the root cause, confirmed by the tenant's own settings](screenshots/v18-root-cause.png)

## Who must be told, and by when

An incident starts legal clocks. `case-zero clocks` computes every deadline from the moment you became aware:

* GDPR and UK GDPR;
* the NIS2 early warning, notification and final report;
* DORA's 4-hour initial notification, with its weekend rule;
* the SEC's four business days, which skip federal holidays;
* NYDFS's 72 hours;
* HIPAA's 60 days.

Each deadline comes with a fact sheet filled from the case. Every fact cites its records, and anything the evidence can't support is left blank in bold for a person to fill in.

```powershell
case-zero clocks .\report --aware 2026-12-13T09:00 --tz Europe/Paris --regimes gdpr,nis2,dora
case-zero review .\report
```

`case-zero review` drafts the post-incident review. It holds an executive timeline from the phishing page to the cleanup check, with time to detect and time to respond, plus the root cause and the NIST CSF 2.0 Respond and Recover outcomes, each marked met, partial or open from the records. Every triage also writes `attack-layer.json` for the MITRE ATT&CK Navigator. Details are in [docs/reporting.md](reporting.md).

![v19: reporting clocks and the post-incident review](screenshots/v19-clocks.png)

## Follow the money

BEC is payment fraud, and money can often be recalled only in the first 24 to 72 hours. With a message trace in the evidence, the report opens a **Money at risk** section and writes `counterparties.csv`:

* **Who to call.** Every outside party that got payment-themed mail from a compromised mailbox, and every partner a lookalike domain impersonated, with first and last contact, the subjects and what to tell them. If money moved, the report says to call the paying bank's fraud line first.
* **Lookalike domains.** Senders and recipients whose domain imitates yours or a regular correspondent's: a swapped or missing letter, `rn` for `m` or `1` for `l`, an international domain with Cyrillic look-alikes, a different ending, or the real name with `-billing` bolted on. A lookalike that writes for days never becomes a "regular correspondent" itself, because the older domain wins.

![Money at risk: a lookalike of a supplier's domain and who to call](screenshots/v7-money.png)

This catches vendor impersonation even when no mailbox in the tenant was taken: the verdict stays *no evidence of compromise*, and the money section shows the impostor, the staff in the thread and the real supplier to call. Message trace exports carry no `Reply-To` header, so a reply silently steered by that header isn't visible here.

## Where it started: the click

Add the victim's browser history, or your web proxy or DNS logs, and Case Zero finds the phishing page they visited before the attacker signed in, then the email that carried it.

```text
evidence/
  Browser/jo@contoso.com/History        # Chrome, Edge or Brave profile (copied, never opened in place)
  Browser/jo@contoso.com/places.sqlite  # or Firefox
  WebProxy/proxy.csv                    # any CSV/JSON with time, user and URL or domain columns
```

![The click: the phishing page, the email that carried it and who else got it](screenshots/v8-click.png)

A visit counts as the lure when it is a sign-in page on a host that isn't Microsoft's, Google's, Okta's or the tenant's own, it shows another sign of phishing (free hosting such as `pages.dev` or `workers.dev`, a lookalike of the tenant or a sign-in provider, a bare IP, a link shortener in front, or the user's address in the URL), and an unfamiliar sign-in to the same account follows within six hours. The report's **The click** section names the page, the email from the message trace that delivered it, and everyone else who received that email, so you can warn them before they click too. The URL, its host and the sender land in `indicators.csv` and the STIX bundle.

On 100 held-out synthetic seeds per scenario, all 300 planted clicks were traced at 99.3% precision. The benign browsing includes a legitimate sign-in page on free hosting that nothing follows, which stays low.

## Google Workspace too

The same office on Gmail gets the same answer. Case Zero reads the Admin SDK Reports API activity for `login`, `user_accounts`, `token` and `admin`, either as the API's JSON or as GAM `report` CSV, and runs the sign-in checks (unfamiliar infrastructure, new country, password spray) plus five Google checks:

* **Google flagged the account:** a suspicious login, a session cookie used suspiciously (the trace of an AiTM kit replaying a stolen cookie), or an account disabled as hijacked.
* **Gmail forwarding to an outside address**, judged by where it was set from at the time.
* **User gave an app access to Gmail:** low for an app the office already uses, high for an unknown app with full mailbox access or one granted from an unfamiliar place.
* **Unvetted app read Gmail from unfamiliar infrastructure:** the attacker using the app's token.
* **Recovery details or 2-step verification changed** from somewhere new.

Collect read-only with an access token that has the `admin.reports.audit.readonly` scope (for example from `gcloud auth print-access-token`):

```powershell
$env:CASEZERO_GOOGLE_TOKEN = (gcloud auth print-access-token)
case-zero collect --platform google --days 30 --triage
```

The token stays in the environment variable and is never written to disk. Remediation steps point to the Admin console, and the hunting section gives Reports API calls for the attacker's addresses and apps. Google's login audit carries no device or user agent, so a login from a new residential country alone stays low: the report says travel can't be ruled out. Which messages were read isn't in these logs either, and the report says so.

## Okta in front of Microsoft 365

When Okta is the identity provider, the phishing, the push spam and the new factor happen at Okta, and Entra only sees the finished federated sign-in. Add the Okta System Log (the `/api/v1/logs` JSON, or the admin console CSV) to the same evidence folder and Case Zero joins the two by user and time, so the storyline starts at the real first access. Three Okta checks run beside the sign-in checks:

* **Okta push fatigue followed by success:** five or more denied pushes in ten minutes, then an approval.
* **Okta flagged the sign-in:** Okta's own high risk or suspected threat, or an anonymizing proxy.
* **New Okta MFA factor or password change from an unfamiliar place.**

```powershell
$env:CASEZERO_OKTA_TOKEN = '<read-only admin API token>'
case-zero collect --platform okta --org https://acme.okta.com --days 30 --out .\case
case-zero collect --tenant contoso.onmicrosoft.com --days 30 --out .\case --triage
```

The first step for an Okta-fronted account becomes clearing its Okta sessions and resetting its factors, because they sign the attacker straight back in to Microsoft 365.

## Beyond the mailbox

In 2026 attackers stopped at the inbox less and less. With a stolen token they register their own device, swap the victim's MFA for theirs, create an admin account, trust their own mail servers and switch auditing off. Case Zero follows them there:

* **Rogue devices.** A device registered from an unfamiliar network, or with the `DESKTOP-` plus eight hex characters name that ROADtools gives rogue devices, and the Device Registration Service sign-in that came before it. A registered device holds a Primary Refresh Token that survives a password reset, so the containment pack deletes it.
* **MFA swapped.** The victim's security info deleted and the attacker's registered minutes later.
* **Mail-flow backdoors.** Inbound connectors from domains the attacker controls, transport rules that blind-copy, redirect, delete or unfilter mail for every mailbox, automatic external forwarding switched back on, and Power Automate flows using the Outlook connector.
* **Backdoor admins.** A new account given an administrator role by the same identity within a day.
* **Audit tampering.** Unified audit ingestion turned off, mailbox auditing disabled or bypassed, retention cut, per-user MFA disabled, Conditional Access policies deleted. The report then says plainly that silence after that point is not innocence.
* **Still trying.** Sign-ins that replay an already revoked session (`AADSTS50133`) after a password reset mean the attacker still holds the old token, and "still active" says so.

![v11: a rogue device and a mail-flow backdoor, both confirmed](screenshots/v11-beyond-mailbox.png)

Routine admin work from the admin's usual network, such as a new laptop, a payroll provider's connector or a user's new phone, stays low. Both new attack scenarios, `device_registration` and `mailflow_backdoor`, are caught on every held-out seed, on tidy and noisy tenants.

## The 2026 playbook

The intrusions that made the news in 2025 and 2026 didn't need a fake login page. The victim signed in on Microsoft's own page, or the help desk handed over the account. Case Zero reads the logs where those show up and names them:

* **ConsentFix.** The victim is asked to "verify" by signing in to the Azure CLI and pasting the resulting link back into the page. Microsoft's own apps show no consent prompt, so that link hands over an authorization code, and the attacker's server keeps the token alive. Case Zero spots a Microsoft developer tool used by someone who doesn't use one, whose token then acts for them from a network they have never used, often in the same session. An engineer who runs the Azure CLI every day stays quiet.
* **Help desk social engineering.** A caller poses as the employee, the help desk resets the password and clears MFA, and minutes later the account signs in and registers a new phone from somewhere new. Case Zero ties the reset to what followed and tells you to ask the help desk who called. A routine reset followed by the user signing in from the office stays quiet.
* **The fake help desk on Teams.** A one-to-one chat from another organization's tenant whose sender calls itself the help desk, IT support or Microsoft. Every person it reached is listed. Those who only got the chat are marked *possible*, not compromised, so you know who to call.
* **Non-interactive and app sign-ins.** `case-zero collect` now pulls non-interactive and service principal sign-ins too. That's where a stolen refresh token keeps working long after the phish, and where an app credential the attacker added gets used.

The containment pack adds the matching fixes: require assignment for Microsoft's developer tools, a call-back rule for help desk resets, and a Teams allow-list of the organizations you actually work with. Both new attacks, `consentfix` and `helpdesk_vishing`, are graded on every held-out seed on the standard, noisy and evasive boards. Details are in [docs/playbook-2026.md](playbook-2026.md).

![v16: ConsentFix and a help desk takeover, both confirmed](screenshots/v16-playbook.png)

## Built to be attacked

The person who wrote these logs may have read this README. Case Zero assumes so:

* **Can these logs be trusted?** Every report says whether the evidence is intact, questionable or tampered with, and why: auditing switched off, records with the same ID and different content, timestamps in the future, a mailbox that goes quiet while its owner keeps signing in, coverage gaps next to the attacker's activity. The verdict says "compromised, and the evidence was tampered with" when that is what it shows. `triage --strict` exits 3 when the evidence isn't intact, 1 when an account is compromised and 0 when nothing was found, so scripts and RMM checks can act on it.
* **Hostile text, neutralised everywhere.** One sanitiser sits under the terminal, the report, the letters, the exports and the hunting queries. Escape sequences that repaint a terminal are stripped; right-to-left overrides and zero-width characters are shown as visible markers such as `⟦U+202E⟧`; cells that would run as spreadsheet formulas are quoted. Names written with hidden characters or mixed alphabets become findings of their own.
* **The careful attacker.** `evaluate --evasive` replays every attack through residential proxies in the victim's own country, with the victim's own browser, tidy rule names and office hours. What is left is behaviour, and the evasive scoreboard is published next to the standard one.
* **Fuzzed on every change.** A fuzzer pushes mutated evidence from every log family, and broken ZIP archives, through the whole pipeline. Each crash it finds becomes a regression test.
* **A supply chain you can check.** Workflow actions are pinned by commit, CodeQL and OpenSSF Scorecard run in CI, and the `.pyz` rebuilds byte for byte from its tag.

The [threat model](threat-model.md) lists every input, what an attacker could try with it and what stops them.

![v12: evidence trust, hostile text and the evasive scoreboard](screenshots/v12-attack-proof.png)

## It learns your tenant

Rules catch what someone has seen before. Case Zero also learns what is normal in the tenant in front of it, from the same logs, on your machine:

* **Behaviour profiles.** For every user: time of day, network, country, browser or client, application and kind of action, smoothed toward the rest of the tenant so a new starter doesn't look like an intruder. Surprise is measured in bits, with the features that drove it.
* **Sessions and sequences.** Events grouped into sessions and scored against a sequence model of the tenant's own habits. A sign-in followed by a new inbox rule and bulk mail reading is a chain this tenant rarely produces.
* **Calibrated confidence.** Every finding carries a probability that it rests on attacker activity, and why: "high severity from an address the user never used". It orders and explains; it never adds, removes or re-grades a finding.
* **Leads.** A report section for sessions no rule flagged that the profiles find very unusual, each with its reasons and evidence. Leads are not findings and change no verdict.

The [model card](model-card.md) covers the inputs, the training data and its hash, the evaluation and the limits. The scoreboard measures calibration on held-out seeds, and runs a rule-blind test: with every rule switched off, how many victims the statistics alone reach.

![v13: calibrated confidence and leads](screenshots/v13-learns.png)

## Ask the case

Point an AI assistant at a triaged case without letting it touch the record:

* **`case-zero mcp`** serves one or more cases over the Model Context Protocol, read-only: verdict, findings, timeline, explain a finding, fetch a record, pivot, coverage and leads. Log values come back in a marked untrusted field, defanged.
* **`case-zero ask`** puts a question to a model on your own machine (Ollama, llama.cpp or any OpenAI-compatible server on localhost) and checks the answer in code: every cited record must exist, every quoted value must be in a cited record, and every claim must cite something. Anything that fails is marked `NOT BACKED`. `--draft executive` and `--draft customer` write checked drafts beside the report, never into it.
* **Prompt injection is evidence.** Text in the logs aimed at an AI tool ("ignore previous instructions", role tags, tool-call syntax) becomes a finding and a trust issue, and is defanged before any model sees it.

The deterministic report, verdict and `case.json` are never changed by any of this. Details are in [Ask the case](ask-the-case.md).

![v14: a checked answer from a local model](screenshots/v14-ask.png)

## Tune it to the tenant

A company VPN, a planned trip or a sanctioned backup service can look like an attacker. Describe them once in an [allowlist](examples/allow.example.toml) and pass it with `--allow allow.toml`:

```toml
[[network]]
reason = "Company VPN egress"
cidrs = ["203.0.113.0/24"]

[[travel]]
reason = "Sales conference in Lisbon"
users = ["maria.silva@contoso.com"]
countries = ["PT"]
from = 2026-11-02
to = 2026-11-06
```

Tuning never hides anything. A matching finding stops counting toward the verdict and moves to a **Suppressed by the allowlist** section of the report, together with the rule and the reason you wrote. Every rule must have a reason, and the allowlist's SHA-256 is recorded in the case.

## Your own checks

Every team has patterns of its own. Write them as TOML, not code, and test them like the built-in pack:

```toml
[[check]]
id = "custom.payroll_rule"
title = "Inbox rule that mentions payroll or direct deposit"
severity = "high"
phase = "defense_evasion"
logs = ["ual"]
operations = ["New-InboxRule", "Set-InboxRule"]
where = [{ field = "details.parameters", op = "matches", value = "(?i)payroll|direct deposit" }]
summary = "{user} got an inbox rule from {ip} that mentions payroll."
```

```powershell
case-zero checks test .\my-checks
case-zero triage .\export.zip --checks .\my-checks
```

A check matches records by log, operation and field conditions, and can count them in a time window per account or IP. Each one carries `expect` examples that must and must not fire, and `checks test` fails when one doesn't. Findings from your checks cite their records like any other, are marked as custom, and the report names the check files and their hash. Loading a check never runs code: the operators are a fixed list, and patterns that can stall on hostile log text are refused. [examples/checks/starter.toml](../responder/examples/checks/starter.toml) has three to copy.

## Bring your Sigma rules

```powershell
case-zero sigma check .\rules
case-zero triage .\export.zip --sigma .\rules
```

Case Zero runs Sigma rules for Microsoft 365, Entra ID and Okta against the raw records, and refuses every rule it can't evaluate exactly, with the reason. Many community cloud rules are written for other log schemas, such as Defender for Cloud Apps alerts or the Activity Log. Those rules are refused, because running them would quietly never match. Of SigmaHQ's 226 cloud rules, 29 run exactly and 197 are refused by name. None is refused for its syntax. CI checks this against a pinned SigmaHQ commit on every change.

Matches become low findings that cite their records. They never move a verdict: one popular SigmaHQ rule matched dozens of sign-ins in every clean test tenant. Details are in [docs/sigma.md](sigma.md).

## Keep a journal that can't be rewritten

```powershell
case-zero journal add .\report --by "Dana" --kind action "Revoked all sessions for avery"
case-zero journal verify .\report
```

Notes, actions and decisions go into a hash-chained, sequence-numbered `journal.jsonl` beside the report. If anyone edits, removes or reorders an entry, `verify` names the first entry that doesn't fit. The signed custody bundle pins the journal's last hash. Two analysts working in copies of the folder can `journal merge`, and neither loses an entry. Details are in [docs/journal-and-handoff.md](journal-and-handoff.md).

## What it answers

For every affected account:

| Question | How it's answered |
|---|---|
| Was the account compromised? | `confirmed`, `likely`, `possible` or `no evidence`, from the combination of initial-access and post-compromise findings |
| When and how did they get in? | The first successful sign-in from attacker infrastructure, or the consent grant when there was no sign-in |
| How did they get past MFA? | Session-token replay (AiTM), push fatigue, legacy protocols or app consent |
| What did they set up to keep access? | Inbox rules, external forwarding, new MFA methods, OAuth grants, mailbox permissions |
| What did they touch? | Mailbox reads, emails sent (with payment-related subjects called out), file downloads |
| Are they still in? | Last attacker activity against any password reset, session revocation or rule removal that followed |

Plus a timeline of the attacker's steps, the user's normal IPs and clients next to the attacker's, a remediation checklist with the PowerShell and Graph commands to run, defanged indicators, and an explicit list of **what these logs cannot tell you** (no MailItemsAccessed without Audit Premium, missing log sources, short windows).

## Hand off to other tools

Every triage also writes these files next to the report:

| File | For |
|---|---|
| `timeline.csv` | Import into [Timesketch](https://timesketch.org/) (or any spreadsheet). One row per cited log record, with the findings that cite it and the file, locator and SHA-256 it came from. |
| `indicators.csv` | Attacker IPs, user agents, forwarding addresses, inbox rule names and OAuth app IDs, with first-seen times and the accounts they touched. |
| `notify.csv` | Everyone who received the attacker's mail, internal or external, with delivery status. It needs a message trace in the evidence. |
| `exposure.csv` | Every message the attacker opened (by InternetMessageId) and every folder they downloaded whole, for the breach-notification review. |
| `indicators.stix.json` | A STIX 2.1 bundle of the IP and email indicators, ready for a TIP, MISP or a blocklist. |
| `misp.event.json` | A MISP event, attributes typed the MISP way, with `to_ids` only on values that are safe to block. |
| `thehive.alert.json` | A TheHive 5 alert with observables, ready for `POST /api/v1/alert`. |
| `iris.case.json` | A DFIR-IRIS case with its IOCs and timeline. |

The exports are deterministic, so the same case always produces the same bytes.

## Contain it, step by step

```powershell
case-zero contain .\report
```

writes a containment pack next to the case: one PowerShell script per compromised account, a checklist for the steps no script should take, and a plain-language README. Case Zero never runs any of it.

* **Dry run by default.** Without `-Apply` a script connects, saves the account's current inbox rules, forwarding, MFA methods, consent grants and mailbox permissions to `before.json`, and changes nothing.
* **Exact targets.** With `-Apply` it revokes sessions, asks you for a new temporary password, and removes only what the case names: the rule with that exact name, forwarding only while it still points at the attacker's address, this user's consent to that app id. If anything has changed since the triage, the step stops and says so.
* **The rest is yours.** Tenant-wide changes (blocking IPs, Conditional Access, an admin consent) and anything the logs can't identify exactly (which MFA method to delete) are manual steps with the place to do them. Google Workspace accounts get a checklist for the Admin console.
* Every run leaves a transcript and a `steps.json` record. Values from the evidence are written as inert PowerShell literals, and CI parses and runs every script against stubs to prove it.

## The letters, drafted

```powershell
case-zero letters .\report --org "Northwind Dental" --contact "Dana Reyes, 555-0100"
```

drafts the messages people actually have to send, and sends none of them:

* a warning to everyone outside the organisation who got mail from a compromised account, and to every partner whose domain was imitated, asking them not to act on payment instructions and to call on a known number;
* a notice to staff who got the attacker's mail, the phishing email or a message from a lookalike domain;
* `incident-summary.md` for the insurer or counsel: what happened, when, which accounts, how they got in, what was read and sent, whether access is still open and what the logs can't tell, with the evidence IDs beside each part.

Every fact comes from the case, and unknowns are written as unknowns. Each letter comes as plain text and as an unsent `.eml` that opens as a draft in Outlook or Apple Mail.

Partners and staff don't all read English: `--lang fr`, `--lang es` or `--lang de` writes the partner and staff letters in French, Spanish or German, with dates in the reader's format. They were written as templates, not machine translated. The insurer summary stays in English.

## Prove the cleanup worked

After remediation, export the logs again and check the closed case against them:

```powershell
case-zero verify .\report\case.json .\evidence-after --out .\verify
```

Each check is passed, failed or unknown, with the log record behind it:

* sessions and refresh tokens were revoked, and the password was reset, after the last attacker activity;
* every persistence item is gone: inbox rules, forwarding, MFA methods, OAuth consents, app credentials, sharing links;
* none of the attacker's IPs or apps has been seen again, on any account;
* a fresh triage of the new logs finds nothing new.

"Unknown" means the new logs can't show it, for example because the Entra audit log wasn't exported. It never counts as a pass. The exit code is 0 only when every check passes, so it fits in a script.

## Who else was hit

BEC rarely stops at one mailbox. After the per-account verdicts, Case Zero takes every IP and OAuth app confirmed on a compromised account and searches every other account in the logs for it. An account that signed in from the attacker's residential proxy two days later is confirmed even when nothing else about the sign-in looks wrong. Accounts that only saw failed attempts are listed as targeted. Mail the attacker sent from the compromised account is listed with the message trace command that finds its recipients. All of this lands in a **Blast radius** section of the report.

## Evidence that stands up

Insurers and counsel ask how they know the report matches the evidence. `case-zero bundle` writes `custody.json` beside the report: the SHA-256 of every evidence file the triage read, re-hashed now and compared with what `case.json` recorded (and of the ZIP it came in), the hash of every output, the tool version, the detection pack, the case fingerprint, who bundled it and when. Add an SSH key and it's signed with `ssh-keygen -Y sign`, which ships with OpenSSH on Windows 10+, macOS and Linux, so the private key never passes through Case Zero:

```powershell
case-zero bundle .\report --evidence .\evidence.zip --operator "Dana Reyes" --sign-key $HOME\.ssh\id_ed25519
case-zero bundle .\report --verify --evidence .\evidence.zip --signers .\trusted_signers
```

`--verify` re-hashes everything, flags any file changed, missing or added since bundling, and checks the signature. The bundle carries its own `allowed_signers` for convenience. That proves nothing changed after signing. To prove who signed, verify against a key you already trust with `--signers`.

## What changed since this morning

During a live incident you pull the logs again every few hours. Give triage the previous case and the report opens with **Since last run**: accounts newly at risk or cleared, verdict changes, new findings, footholds that appeared or are gone, new indicators and more people to warn.

```
case-zero triage .\evidence-2pm --previous .\report-9am\case.json --out .\report-2pm
case-zero diff .\report-9am\case.json .\report-2pm\case.json      # Markdown for the ticket, or --json
```

`diff` exits 1 when things got worse, so it can gate an alert.

## Hunt past the export

Every report ends with ready-to-run queries built from the case's indicators: KQL for Defender XDR advanced hunting (`EntraIdSignInEvents`, `CloudAppEvents`, `EmailEvents`) and Sentinel (`SigninLogs`, `OfficeActivity`, `AuditLogs`), plus `Search-UnifiedAuditLog` and `Get-InboxRule` PowerShell for Purview. They look for the attacker's addresses, kit user agent, rule names, drop boxes and OAuth apps before and after the export window, and in the other tenants you manage. The same queries are written to `hunting.md`. Values are validated and quoted for each language, so a hostile rule name can't turn into query code.

## Many tenants at once

An MSP or a small IR team looks after dozens of tenants. Put one evidence folder or ZIP per tenant in a folder and sweep them all:

```
case-zero sweep .\tenants --out .\sweep
```

Each tenant is triaged in its own process and gets its full report. `sweep\index.html` ranks them by urgency: compromised first, then likely, failed exports, worth a look, and clean. Each row shows the accounts at risk, footholds, people to warn and coverage gaps, with a link to the report. `portfolio.csv` and `portfolio.json` hold the same table for a ticketing system. The exit code is 1 when any tenant needs action, so a scheduled sweep can raise an alert. One unreadable export is listed as failed and never stops the run.

![Case Zero sweep across five tenants](screenshots/v6-sweep.png)

## Pivot on anything

The report's **Workbench** puts every record the case cites, from every log, on one timeline. Click any value, an IP, a network, a session, an app, a phishing host or a message, and the table narrows to everything else it touched. Click a second value to narrow further. Tick the records that matter and export them as CSV for the ticket. It works in the single offline report file, with no server.

![Case Zero workbench pivoting on an attacker IP](screenshots/v9-workbench.png)

## Decisions that stick

When a finding is expected, the owner's new phone on home broadband or the bookkeeper's VPN, say so once:

```powershell
case-zero decide .\report --list
case-zero decide .\report --finding 3 --reason "Owner's new phone, home broadband" --by "Dana" --expires 2026-12-31 --evidence .\export.zip
```

Case Zero writes the narrowest allowlist rule that covers it (those exact addresses, that account, that check, until that date), records who decided and why in `decisions.json`, and re-runs the triage. The finding moves to the report's Suppressed section with the reason and the name, so nothing disappears quietly. A high-severity action inside the account (a rule, forwarding, a sent fraud email) can't be marked expected without `--force`, and the report says when that happened. The app has a **Mark expected** button on every finding.

## Every case makes the next one faster

```powershell
case-zero intel export .\acme-report --out crew.csv --label acme
case-zero triage .\beta-export.zip --intel crew.csv
```

`intel export` writes the attacker's infrastructure from confirmed cases: sign-in IPs, phishing hosts and URLs, phishing senders, lookalike domains, kit user agents and OAuth app ids, with no account names or message content. `triage --intel` flags anything that matches: a sign-in from a known attacker IP, a visit to a known phishing host, mail from a known phishing sender or lookalike. Each match names the case it came from. In watch mode this happens on its own: the infrastructure confirmed at one tenant is checked at every other tenant on the same pass.

## Watch every tenant, hear only about change

`case-zero watch watch.json` makes one pass over a list of tenants. Schedule it and it becomes an early warning for an MSP: a new forwarding rule or a newly compromised account surfaces the morning it appears, not when the customer calls.

```json
{
  "state": "case-zero-watch",
  "webhook": {"url_env": "CASEZERO_WEBHOOK", "format": "teams"},
  "tenants": [
    {"name": "Acme Dental", "evidence": "drops/acme"},
    {"name": "Harbourview", "collect": {"platform": "google", "days": 7}},
    {"name": "Northwind", "collect": {"platform": "okta", "org": "https://northwind.okta.com", "days": 7}}
  ]
}
```

* **Evidence.** A drop folder your own export job fills (the newest folder or ZIP in it is used), or a read-only Google Workspace or Okta collection with the token from the environment. Microsoft 365 needs an interactive sign-in, so use a drop folder for it.
* **Quiet by default.** A tenant whose evidence hasn't changed is skipped. A new case is compared with the last one, and only change for the worse raises an alert: an account newly confirmed or likely compromised, a rule or forwarding newly in place, a new lookalike domain, a new phishing click.
* **Alerts.** Every alert goes to `alerts.jsonl` in the state folder, with the full case kept next to it. The optional webhook (generic JSON, Slack or Teams) gets counts and the case folder, not account names or mail content, unless you set `"include_accounts": true`.
* `case-zero watch watch.json --schedule 60` prints the Task Scheduler and cron lines. The exit code is 1 when there are alerts, so it also fits an RMM check.

## Footholds older than the logs

Audit logs reach back 90 to 180 days, but an attacker's inbox rule keeps forwarding invoices for years. Add the mailbox configuration beside the logs, and Case Zero checks what is set right now, however old it is:

```powershell
Get-InboxRule -Mailbox * | Select-Object MailboxOwnerId,Name,Enabled,RuleIdentity,
  @{n='ForwardTo';e={$_.ForwardTo -join ';'}},@{n='RedirectTo';e={$_.RedirectTo -join ';'}},
  MoveToFolder,DeleteMessage,MarkAsRead,@{n='SubjectOrBodyContainsWords';e={$_.SubjectOrBodyContainsWords -join ';'}} |
  Export-Csv .\evidence\InboxRules.csv -NoTypeInformation
Get-Mailbox -ResultSize Unlimited | Select-Object UserPrincipalName,PrimarySmtpAddress,ForwardingSmtpAddress,
  ForwardingAddress,DeliverToMailboxAndForward | Export-Csv .\evidence\Mailboxes.csv -NoTypeInformation
```

`case-zero collect` pulls every mailbox's inbox rules from Graph as well, and Extractor-Suite's `Get-MailboxRules` and `Get-MailboxRulesGraph` exports work too. A rule that forwards outside the tenant, hides or deletes mail, or targets payment keywords is flagged. If its creation is in the logs, the report confirms it is still active. If it isn't, the report says the foothold is older than the evidence. `verify` uses a fresh configuration export as direct proof that a rule or forwarding is gone.

## Windows endpoints too

When the incident reached a PC, add a Hayabusa timeline to the evidence folder (`hayabusa json-timeline -d <EVTX folder> -L -o timeline.jsonl`, from a KAPE or Velociraptor collection). Case Zero folds those alerts into the same report, one section per host. It covers how far the attack got (execution, credential access, lateral movement, impact), which accounts were involved, what was set up to persist, and what to do next. Mailbox and endpoint evidence sit side by side in one case.

## How it works

```mermaid
flowchart LR
    E["Exports or ZIP<br/>Microsoft 365 · Google · Okta"] --> I["Ingest<br/>hashed, bounded, parallel"]
    I --> B["Baselines<br/>what is normal per user"]
    B --> D["45 detections + pivot<br/>your TOML checks · Sigma"]
    D --> V["Verdict engine<br/>first-hour answers"]
    V --> O["Report · case.json · contain pack ·<br/>letters · clocks · review · ATT&CK layer"]
```

* **Deterministic.** No model decides a verdict. The same files and version always produce the same case fingerprint.
* **Every claim cites evidence.** Each answer links to records that resolve to file, line and SHA-256 in the original export.
* **Unknown is said out loud.** Missing sources, unreadable records, controls the export can't show and facts the evidence can't support go in the report. None of them is silently counted as a pass.
* **Log content is hostile.** Inputs are bounded, symlinks are ignored, everything rendered is escaped, and text aimed at AI tools is flagged and defanged.
* **The baseline can't be poisoned by one bad day.** An IP or client becomes "normal" only by recurring across days.

The full pipeline, the module map, how parallel parsing stays identical to one pass, and what each CI job proves are in [docs/architecture.md](architecture.md).

## How it's tested

There is no openly licensed, realistic BEC dataset, so Case Zero ships a seeded generator (`case-zero generate`) that builds a two-week tenant and hides one of its attacks in it: adversary-in-the-middle session theft, MFA fatigue with forwarding, an illicit OAuth consent grant, device code phishing with files shared out, a password spray that ends in invoice fraud, a secret planted on an app, an AiTM compromise that spreads to a second account through internal phishing, a forwarding rule planted months before the logs begin, or, since v16, a ConsentFix token theft or a help desk reset taken over after a fake IT support Teams chat. Each tenant also contains benign look-alikes: a harmless inbox rule, a real business trip abroad, mistyped passwords, a genuine MFA registration, an admin's Azure CLI device code sign-in, a certificate rollover, a role change and a file shared with a partner.

The grading suite runs 20 seeds of every scenario and requires that:

* every attack is **confirmed on the right account and only that account**,
* every attacker persistence item and action is **cited as evidence**,
* the first attacker sign-in is identified exactly,
* **no benign look-alike** produces a medium or high finding, and clean tenants come back `no evidence`.

Those tests use fixed attacker values, so they can't catch a detection that memorised them. **`case-zero evaluate`** grades on held-out seeds instead. It redraws the attacker's IPs and networks, user agents, timing and inbox rule names on every seed. A third of the draws use residential proxies, and some relay a real browser user agent. It then reports, per scenario and per detection, how often the victim is caught, how precise the findings are and how many innocent accounts get flagged. CI runs it on 100 seeds per scenario and fails below 95% detection or precision, or on any false account. It also runs a noisy-tenant board and an evasive-attacker board (`--evasive`, at least 90% of victims caught), and fuzzes every reader and output. The current scoreboards is in the [v2 datasheet](../datasets/bec-synth-v2/README.md#held-out-scoreboard).

### At tenant scale

`case-zero bench` builds a synthetic month for a tenant of any size, triages it and reports time, memory and whether the verdict still lands on the victim alone:

```
$ case-zero bench --seats 1000
Tenant:   1000 mailboxes, 30 days, 1,230,278 records (852.9 MB of exports)
Triage:   99.1 s (ingest 43.5 s, analysis 55.6 s), 12,421 events/s
Memory:   peak 2902 MB
Verdict:  correct: flagged quinn.larsen@northwind-dental.example (victim quinn.larsen@northwind-dental.example)
```

That's a 4-core cloud VM. Large exports are parsed by one worker per core, and the result is identical to a single pass ([how](architecture.md#parallel-parsing)). Exports stream record by record, so a single file can be up to 2 GB in any format. CI runs a 150-mailbox month on every change and fails if throughput, memory or the verdict regresses.

![v20: parallel parsing, measured](screenshots/v20-scale.png)

More than 1,000 tests run in CI on every push. The `case.json` shape is published as a [JSON Schema](schema/case.schema.json) and checked in the tests.

### Open dataset

The labeled cases are published under CC0. [**v2.0**](../datasets/bec-synth-v2/README.md) has 24 cases covering all eight scenarios, with the attacker's side redrawn per seed. [**v1.0**](../datasets/bec-synth-v1/README.md) has the original 12 cases, some with Windows endpoint timelines. Both come with a SHA-256 manifest, and CI checks that each rebuilds byte for byte. Anyone building BEC detections can test against it and compare results.

## Repository layout

| Path | What |
|---|---|
| [`responder/`](../responder/README.md) | Case Zero: ingestion, enrichment, detections, verdicts, report, CLI and tests |
| [`docs/adr/`](adr/0001-bec-first-responder.md) | Architecture decisions, starting with why Case Zero was rebuilt |
| [`datasets/bec-synth-v2/`](../datasets/bec-synth-v2/README.md) | The open synthetic BEC dataset, randomized edition, with the held-out scoreboard |
| [`datasets/bec-synth-v1/`](../datasets/bec-synth-v1/README.md) | The original synthetic BEC dataset |
| [`docs/sample-reports/`](sample-reports/) | Reports generated from the synthetic scenarios |
| [`site/`](../site/README.md) | The product site and the in-browser lab, live at [case-zero-nine.vercel.app](https://case-zero-nine.vercel.app) |
| [`frontend/`](../frontend/README.md) | The deploy root the host builds the site from |
| `backend/` | The API of Case Zero v2, the SOC simulator this project started as ([v2 README](v2/README.md)) |

## Roadmap

See the [changelog](../CHANGELOG.md) for what shipped in each release. v7 added Google Workspace, Okta in front of Microsoft 365, the money trail with lookalike domains, and signed chain-of-custody bundles ([v7 plan](roadmap/v7-plan.md)). v8 turned the answer into action: a containment pack, the phishing click, watch mode and draft letters ([v8 plan](roadmap/v8-plan.md)). v9 makes it usable without a terminal and lets every case speed up the next: a local app, decisions that stick, shared attacker infrastructure and a pivot timeline ([v9 plan](roadmap/v9-plan.md)). v10 opens it up and earns trust: your own checks as data, accuracy on noisy tenants, package-manager installs with build provenance, and accessible, multilingual reports and letters ([v10 plan](roadmap/v10-plan.md)). v11 follows the attacker beyond the mailbox to devices, connectors, admin accounts and audit settings, v12 makes Case Zero attack-proof, v13 learns each tenant, and v14 lets an AI assistant read a case safely, and v15 brings Sigma rules, a tamper-evident journal and hand-offs to MISP, TheHive and DFIR-IRIS ([v11 to v15 roadmap](roadmap/v11-v15-roadmap.md)). v16 reads the 2026 attacker playbook: ConsentFix, help desk social engineering and fake help desk Teams chats, v17 runs the whole triage in a browser tab, v18 names the root cause and checks the tenant's settings against it, v19 adds the reporting clocks, the post-incident review and an ATT&CK layer, and v20 parses in parallel and documents the architecture ([v16 to v20 roadmap](roadmap/v16-v20-roadmap.md)).

## Security

Case Zero treats every log line as hostile input; the [threat model](threat-model.md) says how. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## License

Code: [MIT](../LICENSE). Synthetic datasets: [CC0](../datasets/bec-synth-v2/README.md).


## New in v30

### Check one email

```bash
case-zero email suspicious.eml
case-zero email suspicious.eml --known lab-partners.com   # a domain you really deal with
pbpaste | case-zero email -                               # pasted text, with less to go on
case-zero email ./junk                                    # every .eml in a folder, or one .mbox, with counts
```

It prints a ruling, the reasons and what to do. When it finds nothing it says so, and that this isn't the same as safe: [it misses tricks it hasn't met](scorecards/email-check.md). The exit code is 2 when the ruling is "Do not act on this email". Outlook `.msg` files are refused with advice on saving as `.eml`.

### Plain English

`case-zero explain report/` prints the "Start here" part of a report: what happened, and the numbered steps.

### Money already sent

```bash
case-zero recall --amount 48200 --sent 2026-11-12T09:30 --timezone -05:00 --payee "Lab Partners" --case report
```

With no options it asks the questions one by one. It writes `1-call-your-bank.txt`, `2-recall-request.txt` and `3-police-report.md`. With `--case` the request quotes what the logs prove. Leave account numbers out: they are filled in by hand.

### Autopilot

```bash
case-zero autopilot setup ~/exports --every week --on mon --at 07:00           # shows the task, changes nothing
case-zero autopilot setup ~/exports --every week --on mon --at 07:00 --apply   # adds it
case-zero autopilot run                                                        # once, now
case-zero autopilot remove
```

Each run writes `digest.html` and `digest.txt` in `~/case-zero-autopilot`. Exit codes: 0 quiet, 1 act today, 3 the check could not see everything. Case Zero reads what your export job leaves in the folder; for Microsoft 365 it does not sign in by itself on a schedule.

### One stolen session, and Microsoft Graph activity

Triage reads `MicrosoftGraphActivityLogs` exports from Log Analytics or diagnostic settings. Where records carry a session or token ID, the report adds "One stolen session, end to end": every action done with it, including those that show no address.

### Practice and grading

`case-zero spot` plays the case of the day. `case-zero scorecard` shows accuracy with each log missing. To grade on your own closed incidents, write a CSV with the columns `evidence` (a folder or ZIP) and `compromised` (addresses, `;` between them, empty when nobody was), then run `case-zero scorecard --labels incidents.csv`.
