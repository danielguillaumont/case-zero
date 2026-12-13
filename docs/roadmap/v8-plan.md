# Case Zero v8 plan: from the answer to the action

v7 answers the first responder's questions across Microsoft 365, Google Workspace and Okta, follows the fraud to the money and seals the case file. What happens next is still left to the reader. The responder copies commands out of a report, works out on their own whether the fix took, has no idea which link the user clicked, finds out about the next compromise from the customer, and writes the letters to partners, staff and the insurer from scratch at 2 a.m.

v8 closes that gap. Case Zero stays read-only and never acts on its own, but everything a person does after the verdict becomes a reviewed, prepared, checkable step.

## Where v7 is weak

| # | Weakness | Why it matters |
|---|---|---|
| W1 | **Remediation is a list of commands in a report.** The responder copies them one by one, with no dry run, no record of what was there before, and no proof afterwards that the fix took. | Most re-compromises come from a step that was skipped: a session not revoked, a second rule left in place, an MFA method not removed. |
| W2 | **The click is unknown.** The storyline starts at the attacker's first sign-in. The phishing page the user visited, and the email that carried it, are missing. | Without the lure, nobody can block it, find the other people who got it, or tell the insurer how it happened. |
| W3 | **Every case starts from a phone call.** Case Zero runs when someone already suspects a problem. MSPs with dozens of tenants have no way to notice a new forwarding rule or a newly suspicious account the morning it appears. | A BEC caught on day one costs a password reset. Caught on day ten, it costs a wire. |
| W4 | **The letters are still blank pages.** v7 lists who to call, but the partner warning, the staff notice and the insurer summary are written by hand, under pressure, from the report. | These are the documents people actually send. Getting the facts wrong in them is worse than sending them late. |

## v8 milestones

Each milestone is one pull request with tests. Nothing merges unless CI, the grading suite, the held-out scoreboard and the scale benchmark all pass.

### M1. Containment pack (W1)

* `case-zero contain <case folder>` writes one reviewed script per compromised account: `contain-<user>.ps1` for Microsoft 365 (and Okta session clearing), and a step-by-step checklist for Google Workspace and anything without a safe command.
* Scripts are dry runs by default. They run only with `-Apply`, read and save the current state first (rules, forwarding, MFA methods, consent grants) to a `before-<user>.json`, act only on the exact objects the case names (rule by name and identity, the app by id), and write a transcript.
* `case-zero contain --check <case folder> <new evidence>` re-reads fresh evidence (mailbox state, sign-ins) and says, step by step, whether each containment step is confirmed, not yet visible, or failed (the rule is still there, a new sign-in came from the attacker's IP after the revocation).
* No step runs without a person. The pack is a file the responder reads and runs.

### M2. The click (W2)

* Parse browser history from the user's machine: Chromium (Chrome, Edge, Brave) `History` and Firefox `places.sqlite`, read with the standard library `sqlite3` module from a copy, never in place. Parse web proxy and DNS logs from a generic CSV/JSON shape (time, client, user, URL or domain).
* Find the lure: visits in the window before the attacker's first sign-in that look like adversary-in-the-middle phishing, scored on things that hold up offline: a sign-in page path (`/common/oauth2`, `/login`, `/owa`) on a host that isn't Microsoft's or Google's, hosting on free or disposable platforms, lookalikes of the tenant or a partner domain, URL shorteners and redirect chains, and the time gap to the attacker's sign-in.
* Join the lure to the email that delivered it, when message trace shows a message to the user shortly before the visit, and list the other recipients of the same sender and subject as **Also received the lure**.
* The storyline and report start at the click, with its evidence cited like every other step.
* Synthetic browser history and proxy logs for the AiTM scenarios, graded on held-out seeds.

### M3. Watch mode (W3)

* `case-zero watch <watch.json>` runs on a schedule (Task Scheduler or cron, `--once` per run): for each tenant it collects read-only with the existing collectors or reads a drop folder, triages, and diffs against the last run.
* It raises an alert only on change that matters: a new or worse account verdict, a new forwarding destination or rule in place, a new lookalike domain in the money trail. Unchanged findings stay quiet.
* Alerts go to a local file and, optionally, a webhook (generic JSON, plus Slack and Teams message shapes). The webhook gets counts and a case reference, not mailbox content.
* State lives in one folder per tenant, with the case files kept so every alert can be opened as a full report.

### M4. The letters (W4)

* `case-zero letters <case folder>` writes drafts, never sends them: a warning to each counterparty in the money trail, a notice to staff who received mail from a compromised account, and an incident summary for the insurer or counsel (what happened, when, which accounts, what was read or sent, what was done, what is still unknown).
* Every fact in a draft comes from the case and cites it. Unknowns are written as unknowns. No legal advice, and a note that notification duties depend on the jurisdiction.
* Drafts come as plain text and as unsent `.eml` files that open in Outlook or Apple Mail ready to edit.

## Out of scope for v8

* Running containment automatically, or from a webhook. A person reads and runs the pack.
* Sending any message. Case Zero drafts, people send.
* Live endpoint collection. Case Zero reads the browser files or logs it is given.

## After v8

Candidate themes for v9 and later: a timeline workbench for long incidents (pivot by IP, ASN, session and message across sources), a privacy-preserving shared indicator feed between Case Zero users, and a local web app so a non-technical owner can run the whole flow without the command line.
