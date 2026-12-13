# Case Zero v9 plan: anyone can run it, and every case makes the next one faster

v8 turned the verdict into prepared action. Case Zero now answers the first-hour questions across Microsoft 365, Google Workspace and Okta, finds the click, follows the money, contains, watches and drafts the letters. Two things still hold it back from being the tool people reach for first.

It is a command-line tool. The office manager at a twelve-person practice, the person who actually notices the strange forwarding rule, won't open a terminal. And every case starts from zero: the attacker infrastructure confirmed at one customer on Monday is not used to catch the same crew at another customer on Tuesday, a responder who decides a finding is expected has to hand-write allowlist TOML, and a long incident is read as a list, not explored.

v9 makes Case Zero usable without the command line and makes it learn from its own cases, while staying offline, read-only and local.

## Where v8 is weak

| # | Weakness | Why it matters |
|---|---|---|
| W1 | **Command line only.** Every feature needs a terminal and a typed path. | The people closest to a small-business BEC are not the people who use a CLI. MSP technicians want one screen per case. |
| W2 | **Decisions are lost.** When a responder decides a finding is expected (the owner's new phone, the bookkeeper's VPN) they edit TOML by hand, and the reason lives nowhere. | The same false alarm comes back on the next run, and the case file doesn't record who decided what. |
| W3 | **Every tenant is an island.** An IP, lure host or lookalike confirmed in one case does nothing for the next tenant, even inside the same MSP's watch. | BEC crews reuse infrastructure across victims for days. The second victim is the cheapest one to catch. |
| W4 | **Long incidents are hard to read.** The report is ordered by account and finding. Pivoting from an IP to everything else it touched, across sources, means searching the page by hand. | Incidents with several accounts, a click, a consent grant and a fraud thread need exploration, not just a narrative. |

## v9 milestones

Each milestone is one pull request with tests. Nothing merges unless CI, the grading suite, the held-out scoreboard and the scale benchmark all pass.

### M1. A local app (W1)

* `case-zero app` starts a small web app on `127.0.0.1` with a random per-run token in the URL, opens the browser, and serves no external resources (strict Content Security Policy, no CDN, no telemetry).
* One screen walks the flow: choose an evidence folder or ZIP, see the coverage check, run the triage, read the report, then download the containment pack, the letters and the custody bundle.
* Built on the standard library `http.server`. Uploads are size-limited and written to a private case folder. Every state-changing request needs the token. Nothing listens on another interface.

### M2. Decisions that stick (W2)

* In the app, and with `case-zero decide`, mark a finding as expected with a reason and an expiry. Case Zero writes the matching allowlist rule (scoped to the user and the network or app, never broader) and re-triages.
* Decisions are kept in `decisions.json` next to the case: who, when, why, which finding, which rule. The report lists them, and the custody bundle hashes them.
* A decision never hides a high-severity post-access action on its own: suppressing one needs `--force` and is called out in the report.

### M3. Shared attacker infrastructure (W3)

* `case-zero intel export` writes the attacker infrastructure from confirmed cases (sign-in IPs, lure hosts and URLs, phishing senders, lookalike domains, kit user agents, OAuth app ids) as CSV and STIX, with no victim data.
* `triage --intel <file>` (repeatable) adds a check for activity that matches known attacker infrastructure: a sign-in from a known IP, a visit to a known lure host, mail from a known sender or lookalike. A match is evidence, with the feed and the original case cited.
* Watch mode builds a portfolio feed from every tenant's confirmed cases and applies it to the rest on the same pass, so a crew caught at one customer is flagged at the next.

### M4. A timeline you can pivot (W4)

* The report gains a workbench: every cited record on one timeline across sources, with filters by account, IP, ASN, session, app, host and message, and a click on any value to pivot to everything else it touched.
* Selected records export as CSV for the case notes. All of it runs inside the single report file, offline.

## Out of scope for v9

* A hosted service or any cloud component. The app runs on the responder's machine and listens only on loopback.
* Sharing intel automatically with anyone. Export and import are files the responder chooses to pass on.
* Automatic remediation. Unchanged from v8.

## After v9

Candidate themes for v10: a detection SDK so teams can add their own checks with tests, packaging for winget and Homebrew with signed builds, accuracy work against real-world public incident data, and accessibility and localisation of the report and letters.
