# Case Zero v6 plan: from one incident to every mailbox you look after

v5 gives a complete answer for one incident: who was compromised, what they read, who got the fraud mail, and whether the export can be trusted. That only helps after somebody already suspects a BEC. Most compromises are found late, by a customer asking why an invoice wasn't paid. And the people who most often face them, MSP technicians and small IR teams, look after dozens of tenants, not one.

v6 turns Case Zero from a tool you run once you know something is wrong into a tool you run routinely: across tenants, over time, and on what a mailbox looks like right now, not only on what the logs still hold.

## Where v5 is weak

| # | Weakness | Why it matters |
|---|---|---|
| W1 | **Only sees what the logs still hold.** Audit logs keep 90 to 180 days. An inbox rule or OAuth grant created a year ago is still forwarding mail today, and v5 can't see it. | The most damaging BEC footholds are often the oldest. |
| W2 | **One tenant at a time.** An MSP with 40 tenants has to run triage 40 times and read 40 reports. | Routine checks only happen if they're cheap. |
| W3 | **No memory between runs.** Re-running triage with a day more logs gives a new report, but doesn't say what changed. | During a live incident, "what's new since this morning" is the question. |
| W4 | **The answer stops at the export window.** Indicators are listed, but hunting for them further back, or in Defender and Sentinel, is left to the analyst. | The case grows past the export, and the hand-off should be one click. |
| W5 | **Built for specialists.** A technician has to know the commands, the export layout and what `doctor` means. | Non-specialists handle most small-business incidents. |

## v6 milestones

Each milestone is one pull request with tests. Nothing merges unless CI, the grading suite, the held-out scoreboard and the scale benchmark all pass.

### M1. What the mailbox looks like now (W1)

* Read point-in-time mailbox configuration beside the logs: inbox rules (`Get-InboxRule | Export-Csv`, Extractor-Suite `Get-MailboxRules` and `Get-MailboxRulesGraph`, and Graph `messageRules` JSON) and mailbox forwarding (`Get-Mailbox` with `ForwardingSmtpAddress`, `ForwardingAddress` and `DeliverToMailboxAndForward`). `collect` also pulls every mailbox's inbox rules from Graph, read-only.
* State detections: rules that forward or redirect outside the tenant, or that delete, hide or mark as read mail on payment or security keywords, and mailbox-level external forwarding. Each one is checked against the logs. If its creation is in the logs, it joins the storyline. If it predates the logs, the report says so: *this foothold is older than your evidence*.
* Synthetic generator: snapshot exports for every scenario, and a new `dormant_rule` scenario where the attacker's rule was created before the log window.

### M2. Sweep many tenants (W2)

* `case-zero sweep <folder>` triages every evidence folder or ZIP under a folder, one per tenant, and writes a portfolio page: each tenant's verdict, accounts at risk, coverage problems and a link to its full report. Tenants are sorted by urgency, and the exit code says whether any needs attention.
* Runs tenants in parallel processes with a bounded worker count. One bad export never stops the sweep.

### M3. What changed since the last run (W3)

* `case-zero diff old/case.json new/case.json`, and a **Since last run** section when triage is given `--previous case.json`: new and resolved accounts, new findings, new indicators, persistence that appeared or was removed, and verdict changes. The output is machine-readable for ticket updates.

### M4. Hunt past the export (W4)

* For each case, write ready-to-run hunting queries for the indicators and findings: KQL for Microsoft Defender XDR advanced hunting and Sentinel, and `Search-UnifiedAuditLog` PowerShell for the Purview audit log, each covering a longer window than the export.
* Queries are generated from structured indicators with strict escaping, never from free text, and tested for syntax shape.

### M5. Guided mode (W5)

* `case-zero guide` walks a non-specialist through the whole job in plain language: collect or point at an export, check coverage and explain each gap, triage, open the report, and list the next three things to do. Every step prints the command it ran, so the guided run teaches the expert path.

## Out of scope for v6

* A web service or a multi-user UI. The report file and the portfolio page stay the product.
* Automatic remediation. Case Zero stays read-only, and `collect` only reads.
* An LLM narrative. Every sentence stays traceable to a record.

## After v6

Candidate themes for v7 and later: other identity platforms (Google Workspace, Okta), payment-fraud specifics (invoice and bank-detail change detection in sent and received mail metadata), and a signed evidence bundle for insurers and counsel.
