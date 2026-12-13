# Case Zero v16 to v20: from a strong tool to an industry-grade product

v15 answers the first-hour questions for business email compromise across Microsoft 365, Google Workspace and Okta. It contains the attack, drafts the letters, keeps a tamper-evident journal, runs Sigma rules and hands off to MISP, TheHive and DFIR-IRIS. On 100 held-out seeds per scenario, it catches every victim and flags no innocent account, on tidy, noisy and evasive tenants alike.

This roadmap covers the next five releases. It draws on four sources:

- what attackers did to cloud identity and email in 2026;
- what the large incident response teams publish about how they work;
- what comparable open source tools do;
- an honest look at where Case Zero is weakest.

## What we learned

### Attacks in 2026

* **Token theft moved to tokens nobody watches.** The ConsentFix kits (v3 released publicly in 2026) trick a signed-in user into handing over an OAuth authorization code for a first-party Microsoft app such as Azure CLI. These apps are often exempt from Conditional Access. No password or MFA prompt appears. The attacker then redeems the code from their own infrastructure ([Push Security](https://pushsecurity.com/blog/consentfix-v3-analyzing-a-new-toolkit), [CSA](https://labs.cloudsecurityalliance.org/research-rb/csa-research-note-consentfix-v3-azure-oauth-mfa-bypass-autom/)). Device code phishing rose sharply across 2026, including from Tycoon2FA operators ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-oauth-device-code-phishing-surge-20260405/), [eSentire](https://www.esentire.com/blog/tycoon-2fa-operators-adopt-oauth-device-code-phishing)). **The defender's tell:** the victim's own address makes the interactive sign-in, and a different, rented address uses the tokens. That second half shows up mostly in the *non-interactive* sign-in log, which Case Zero doesn't collect yet.
* **The phone replaced the email.** Malicious Teams calls ran at nearly ten times the mid-2025 baseline, and help-desk impersonation reached 31% of them by June ([Microsoft, Q2 2026](https://www.microsoft.com/en-us/security/blog/2026/07/23/email-threat-landscape-q2-2026-trends-and-insights/)). Voice phishing is now the second most common initial access vector in Mandiant's investigations, at 11% ([M-Trends 2026](https://www.helpnetsecurity.com/2026/03/24/mandiant-m-trends-2026/)). The pattern has two forms:
  * an external tenant opens a one-to-one Teams chat as "IT Help Desk" ([Microsoft](https://microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access), [Elastic](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/integrations/o365/initial_access_teams_rogue_helpdesk_chat));
  * an attacker calls the real help desk and has the victim's password or MFA reset.

  The second form is the UNC3944 / Scattered Spider playbook.
* **Speed.** In the fastest cases, attackers went from initial access to data theft in 72 minutes, and identity weaknesses played a part in nearly 90% of investigations ([Unit 42, 2026](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report)). The median hand-off between access brokers and the next group is now 22 seconds ([M-Trends 2026](https://www.helpnetsecurity.com/2026/03/24/mandiant-m-trends-2026/)). MFA was bypassed in 79% of European BEC cases, and dwell time without monitoring was 18 days ([Eye Security](https://eye.security/report/business-email-compromise-report-europe/)).

### How the large IR teams work

* **They answer "how did they get in, and what would have stopped it".** Microsoft IR's write-ups end with the control that failed: external Teams access open, Quick Assist available, an app exempt from Conditional Access. Case Zero names the attack, but not the setting that let it happen.
* **They work to clocks.** Many deadlines now land inside the first 72 hours ([Skadden, 2026](https://www.skadden.com/insights/publications/2026/10/the-new-cyber-incident-response-playbook)):
  * **NIS2:** 24-hour early warning, then 72-hour notification;
  * **DORA:** 4/24/72 hours;
  * **GDPR:** 72 hours;
  * **NYDFS:** 72 hours;
  * **SEC 8-K:** four business days after materiality.

  NIST SP 800-61 Rev. 3 (April 2025) moved incident response into the CSF 2.0 functions. Responders need the facts each report asks for, pulled from the evidence, and a clock that started when the team became aware.
* **They work from one timeline across many sources.** Unit 42 notes that the signals were usually in the logs but spread across disconnected sources. Case Zero already joins sign-in, audit, mail-flow and browser data. The gap is the logs it doesn't collect.

### Comparable tools

| Tool | What it does well | What Case Zero takes |
|---|---|---|
| [Microsoft-Extractor-Suite](https://github.com/invictus-ir/Microsoft-Extractor-Suite) and [Microsoft-Analyzer-Suite](https://github.com/evild3ad/Microsoft-Analyzer-Suite) | Collects everything, including tenant configuration (CA policies, MFA status, OAuth permissions, transport rules); the analyzer turns each export into charts | Read-only collection of the tenant settings that decide root cause; reading their export layout so teams already using them can run triage on it |
| [CISA Untitled Goose Tool](https://cisa.gov/news-events/alerts/2023/03/23/untitled-goose-tool-aids-hunt-and-incident-response-azure-azure-active-directory-and-microsoft-365) | Pulls non-interactive and service principal sign-ins as well as interactive ones | The same breadth of sign-in collection |
| Elastic and Sentinel content | Rules for Teams external help-desk chats and first-party app abuse | Detection logic, re-implemented and tested on held-out scenarios |
| Timesketch, DFIR-IRIS | Shared timelines and case management | Already exported; v19 adds the reporting layer on top |

### Where Case Zero is weakest

1. **The public face is stale.** The repository homepage still points at the v2 SOC simulator on Vercel, backed by the old API on Render. Anyone who clicks it, an interviewer included, sees a project that no longer exists.
2. **Its collection is blind to token replay.** Non-interactive and service principal sign-ins aren't collected or read.
3. **It names the attack but not the cause.** Nothing says which tenant setting made it possible or how to close it.
4. **Its reporting stops at the technical report.** There are no regulatory clocks and no fact sheets for notification.
5. **It's slower than v10.** The 2x speed bar from v15 was missed.

## Rules that hold for every release

* Standard library only, offline by default, and read-only against tenants. Nothing leaves the machine without an explicit flag.
* No autonomous response, and no AI that changes rules or verdicts.
* Every release passes the grading suite, the standard, noisy and evasive scoreboards, byte-for-byte dataset rebuilds, the fuzzer, SigmaHQ `--strict` and the scale benchmark, on Linux and Windows. Each release adds its own measured bar.
* Unsupported input fails loudly.

## v16: The 2026 playbook

* **M1. Every sign-in.** `collect` also pulls non-interactive user sign-ins and service principal sign-ins. `triage` reads them in Graph, Entra portal CSV and Extractor Suite layouts, and records which kinds of sign-in the case had.
* **M2. Stolen authorization codes and first-party apps.** This covers:
  * an interactive sign-in to a first-party app often exempt from Conditional Access (Azure CLI, Azure PowerShell, Microsoft Authentication Broker and other FOCI clients) by a user who has never used it;
  * the same session's tokens then used from different, unfamiliar infrastructure (the ConsentFix split);
  * token use against Graph, Exchange or SharePoint from an address the interactive sign-in never touched.
* **M3. The help desk call.** This covers:
  * a one-to-one Teams chat from a foreign tenant whose display name or address poses as IT support;
  * a password or MFA reset done by an administrator for an account, followed within hours by a sign-in or a new MFA method from unfamiliar infrastructure;
  * the two joined into one chain when both happen.
* **M4. Two new scenarios.** `consentfix` and `helpdesk_vishing` join the generator, the held-out scoreboards and the published dataset.

**Bar:** both new scenarios are caught on all 100 held-out seeds, on the standard, noisy and evasive boards, with no innocent account flagged. Every existing scenario stays at 100%.

## v17: Case Zero on the web

* **M1. A real product site** replaces the stale v2 simulator at the repository homepage. It explains what Case Zero answers, shows the measured scoreboards and links the signed downloads.
* **M2. Triage in the browser.** Drop an export ZIP or folder onto the page. The real Case Zero engine, compiled to WebAssembly with Pyodide, runs the triage on your machine and shows the report. Nothing is uploaded, and the page works offline once loaded. The same code that the CLI runs runs here, so the verdict is identical.
* **M3. Docs on the site,** built from `docs/` so they never drift.
* **M4. The v2 simulator retired** from the site and the README. Its code stays in history and in the v2.0.1 release. The old Render API can be suspended from the Render dashboard.

**Bar:** the browser triage gives the same case fingerprint as the CLI on every published dataset case. Lighthouse accessibility is at least 95. The page makes no network request after load while a case is triaged.

## v18: Root cause and hardening

* **M1. Read the tenant's settings.** `collect` reads, read-only:
  * Conditional Access policies and named locations;
  * the authentication methods policy, including whether device code flow is blocked;
  * user consent settings;
  * security defaults;
  * Teams external access and federation;
  * whether audit logging is on.

  `triage` also accepts Extractor Suite exports of the same settings.
* **M2. "How they got in, and what would have stopped it".** Each finding links to the settings that allowed it. Examples: device code allowed for everyone; Azure CLI excluded from Conditional Access; users allowed to consent to apps; Teams open to every external tenant. Each link gives the exact change and the command to make it, ordered by how many findings it would have stopped.
* **M3. Posture without an incident.** `case-zero posture` runs the same checks on a healthy tenant. It flags the settings behind the attacks Case Zero detects, and shows each one in the same evidence-cited style.

**Bar:** every scenario's root cause is named correctly on every held-out seed, and the posture checks give no false finding on a hardened reference configuration.

## v19: Reporting clocks

* **M1. The clocks.** `case-zero clocks REPORT --aware 2026-12-13T09:00Z --regimes nis2,gdpr,dora,sec,nydfs` shows each deadline in local time. It also says which facts each report needs, filled from the case: what happened, when, which accounts, what data was exposed, and what has been done. Facts the evidence can't support are left blank and marked.
* **M2. NIST SP 800-61 Rev. 3 and CSF 2.0.** The journal and case map to the CSF Respond and Recover outcomes. A post-incident review draft is filled from the case and the journal.
* **M3. ATT&CK Navigator layer** for the case, plus an executive timeline that runs from first access to containment.

**Bar:** every deadline is computed correctly against a table of worked examples (time zones, weekends and SEC business days), and nothing in a fact sheet is asserted without a cited record.

## v20: Scale and polish

* **M1. Faster.** Parse the audit log in parallel byte ranges and stream records into a compact store. **Target:** the 150-seat benchmark twice as fast as v15, and a ten-million-record tenant within a fixed memory budget.
* **M2. Many tenants.** A portfolio view for service providers: one command triages every tenant folder and ranks the cases.
* **M3. Interview-ready.** An architecture document with diagrams, a recorded walkthrough of a case, and a README that leads with measured results. Every claim links to the CI job that proves it.

**Bar:** the speed target is met, or the release says by how much it fell short and why.
