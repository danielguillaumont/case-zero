# Case Zero v7 plan: every mailbox, the money, and evidence that stands up

v6 made Case Zero a routine tool for Microsoft 365: it finds footholds older than the logs, sweeps many tenants, tracks change between runs, hunts past the export and guides a non-specialist. Three things still stop it from being the tool a small-business responder reaches for first. A third of small businesses run Google Workspace, not Microsoft 365. Many Microsoft 365 tenants sign in through Okta, so the sign-ins that matter aren't in Entra. And the question the business owner actually asks, *did we lose money and who do we call*, is answered only indirectly.

v7 widens Case Zero to the other common identity and mail platforms, follows the fraud to the money, and makes the case file something an insurer or a lawyer can check independently.

## Where v6 is weak

| # | Weakness | Why it matters |
|---|---|---|
| W1 | **Microsoft 365 only.** Google Workspace tenants get nothing. | The same BEC playbook (phish, forward, impersonate) hits Gmail. No free offline tool triages a Workspace export. |
| W2 | **Blind to federated sign-in.** When Okta is the identity provider, Entra only sees a federated token. The phishing, the MFA push spam and the new factor are in the Okta System Log. | Okta-fronted tenants look clean in v6 even when the account was taken over. |
| W3 | **The fraud itself is invisible.** v6 finds the attacker inside the mailbox, but not the lookalike domain they registered, the reply-to swap that steered a thread, or which payment conversations were touched. | Funds can often be recalled only in the first 24 to 72 hours. The owner needs the list of counterparties to call, now. |
| W4 | **The case file can't be checked by a third party.** The fingerprint proves the same input gives the same output, but nothing ties the output to the exact evidence files or says who produced it and when. | Insurers and counsel ask for chain of custody before they rely on a report. |

## v7 milestones

Each milestone is one pull request with tests. Nothing merges unless CI, the grading suite, the held-out scoreboard and the scale benchmark all pass. Every new parser gets synthetic data from the generator, so it is graded on held-out seeds like the Microsoft sources.

### M1. Google Workspace (W1)

* Parse the Admin SDK Reports API activity JSON (`activities.list` for `login`, `user_accounts`, `token`, `admin` and `gmail`) and the admin console's audit log CSV export. Events map to the same model as Microsoft sources, so baseline, storyline, report and exports work unchanged.
* Checks: suspicious and successful logins from unfamiliar infrastructure (`login_success`, `suspicious_login`, `login_verification`), out-of-domain forwarding (`email_forwarding_out_of_domain`), 2-step verification disabled or recovery details changed, third-party OAuth grants with mail scopes (`token` `authorize`), and admin-side mail routing or delegation changes.
* `collect --platform google` reads the same reports read-only with a service account the customer supplies, and `doctor` explains Workspace coverage.
* Synthetic Workspace tenant and an AiTM-to-forwarding scenario.

### M2. Okta in front of Microsoft 365 (W2)

* Parse the Okta System Log (`/api/v1/logs` JSON and the admin console CSV): `user.session.start`, `user.authentication.auth_via_mfa`, `system.push.send_factor_verify_push` and denials, `user.mfa.factor.activate`, `user.account.reset_password`, with `client.ipAddress`, user agent, ASN and Okta's own `securityContext` and risk fields.
* Join Okta sign-ins to Entra federated sign-ins and mailbox activity by user and time, so the storyline starts at the real first access. Checks: push fatigue, new factor after a risky session, session from hosting or proxy infrastructure, and Okta-flagged risk.
* Synthetic federated tenant and an Okta push-fatigue scenario.

### M3. Follow the money (W3)

* Lookalike domains: from message trace and mailbox activity, find inbound and outbound mail with domains that imitate the tenant's or a frequent partner's (edit distance, homoglyphs, added hyphens or words, TLD swaps), first seen during the incident.
* Thread steering: replies whose `Reply-To` or recipient moves from a partner to a lookalike or a free-mail address, when headers are present.
* A **Money at risk** section and `counterparties.csv`: every external party in payment-themed conversations the attacker touched, with first and last contact, the domains involved and a plain instruction (call them on a known number, ask the bank to recall).
* Synthetic vendor-impersonation scenario with a lookalike domain and a steered thread.

### M4. Evidence that stands up (W4)

* `case-zero bundle` writes a chain-of-custody package: SHA-256 of every evidence file read (and of the ZIP it came in), tool version and detection pack, the case fingerprint, the outputs, the operator's name and the time, as `custody.json`.
* Optional signature with an SSH key (`ssh-keygen -Y sign`, already on Windows 10+, macOS and Linux), and `case-zero bundle --verify` that re-hashes everything and checks the signature, with no Case Zero install needed beyond the `.pyz`.
* The report's footer names the bundle and its hash.

## Out of scope for v7

* Contacting banks, partners or users. Case Zero lists who to call, people make the calls.
* Automatic remediation. Case Zero stays read-only, and every collector only reads.
* An LLM narrative. Every sentence stays traceable to a record.

## After v7

Candidate themes for v8 and later: a timeline workbench for long incidents (pivot by IP, ASN, session and message across sources), endpoint and browser evidence for the AiTM click (browser history, proxy logs), and a privacy-preserving shared indicator feed between Case Zero users.
