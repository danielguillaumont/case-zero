# Case Zero v21 to v30: from a tool experts respect to one anyone can use

v20 is strong where specialists look: detections, evidence, scoreboards, exports. It is weak where everyone else looks. This roadmap takes the next ten steps. It starts from an honest critique, then from what attackers did in late 2026, then from what comparable products do.

## The critique

| # | Blind spot | Why it matters |
|---|---|---|
| B1 | **The site talks to specialists.** "Adversary-in-the-middle", "held-out boards" and "WebAssembly" appear before the page says what happened to whom. The demo needs a 12 MB download before it shows anything. | An owner, an insurer or a recruiter leaves without learning what the product does. |
| B2 | **You need a log export to start.** Most people who suspect fraud have one thing: a strange email. | The most common question, "is this email real?", gets no answer. |
| B3 | **Real session IDs are misread.** Exchange and SharePoint records nest the session inside `AppAccessContext`. Case Zero stored that whole object as text, so it never matched a sign-in. The synthetic logs did not use the real shape, so no test caught it. | On real tenants, the strongest link there is (this action came from that stolen session) was lost. |
| B4 | **Perfect scores on complete logs.** Every scoreboard grades tenants that kept and exported every log. Real cases arrive with logs missing. | 100% means less than it seems until we show what happens without the sign-in log. |
| B5 | **It only runs when someone remembers.** `watch` exists, but setting it up means writing a config file and a scheduled task by hand. | Small teams never get to the weekly check that would have caught the attack early. |
| B6 | **The report says what, not how.** Steps are PowerShell. The person who gets the call often works in the admin portal. | The first hour is lost on finding the right page. |

## What changed in the threat

| Development | Source | Where it lands |
|---|---|---|
| Token theft and AiTM phishing more than doubled in the first half of 2026. New kits such as Demon Cookies (December 2026) deliver through e-sign PDFs and calendar invites. | [MDDR 2026 summary](https://blog.oceanleaf.ch/mddr-2026/), [ZeroBEC](https://zerobec.com/blog/demon-cookies-microsoft-365-aitm-phishing-kit) | v22, v23 |
| Microsoft now ties sign-ins, mail, files, Teams and Graph calls together with one session ID and one token ID. | [Microsoft Learn](https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-track-linkable-identifiers) | v23 |
| Payroll diversion: rules that hide messages from the HR system, then a changed direct deposit. | [Microsoft, Storm-2657](https://www.microsoft.com/en-us/security/blog/?p=142956), [MDDR 2026 summary](https://blog.oceanleaf.ch/mddr-2026/) | v24 |
| Multi-stage campaigns: 600+ emails from one stolen mailbox, then bounces and worried replies deleted. | [Microsoft, January 2026](https://www.microsoft.com/security/blog/2026/01/21/multistage-aitm-phishing-bec-campaign-abusing-sharepoint/) | v24 |
| Direct Send: mail that looks internal, sent with no account at all. | [Varonis](https://www.varonis.com/blog/direct-send-exploit) | v22, v24 |
| Stolen application secrets used to sign in as the app itself (November 2026). | [Huntress](https://support.huntress.io/hc/en-us/articles/57116045727379-2026-November-Suspicious-Entra-App-Sign-Ins-from-a-Malicious-IP) | v24 |
| Copilot answers whatever the signed-in account may read, including for a thief. Its use is audited. | [Copilot audit schema](https://learn.microsoft.com/en-us/office/office-365-management-api/copilot-schema) | v24 |
| Speed decides recovery. IC3's recovery team froze $507M of $833M in 2025 (61%). FinCEN asks for reports within 72 hours. | [IC3](https://www.ic3.gov/Outreach/Brochures/IC3-FFKC_Domestic.pdf), [FinCEN](https://www.fincen.gov/system/files/2026-04/RRPFactSheet.pdf) | v26 |

## Where Case Zero stands against the alternatives

* **Managed identity monitoring** (Huntress, Petra, Blackpoint) watches around the clock with people behind it. It needs a subscription and a connected tenant. Case Zero works on the day of the incident, on a tenant nobody was watching, without sending data to anyone. It does not replace a 24/7 team, and it should say so.
* **Collectors and analyzers** (Microsoft-Extractor-Suite and similar) gather the evidence well and leave the conclusion to an expert. Case Zero reads their output and gives the conclusion.
* **Nobody** in either group lets a visitor try the real engine on real-looking evidence in ten seconds, or publishes how it does when logs are missing.

## The ten versions

| Version | Name | What someone can do that they couldn't before |
|---|---|---|
| **v21** | The front door | Understand Case Zero in one minute without a technical word. The page tells one attack as a story and shows the real report at once, from a case built by the real engine when the site is built. |
| **v22** | Is this email real? | Drop one suspicious email in the browser or run `case-zero email`. Get "do not pay", the reasons in plain words, and what to do. |
| **v23** | One stolen session | Follow one stolen session across sign-ins, mail, files, Teams and Graph calls, and see every action it made. Reads Microsoft Graph activity logs. Fixes B3. |
| **v24** | The 2027 playbook | Catch payroll diversion, cover-ups, mass phishing from a stolen mailbox, Direct Send spoofing, stolen app secrets and Copilot used for reconnaissance. New scenarios on every scoreboard. |
| **v25** | Plain English | Open the report on "What happened" and "Do this now": numbered steps with the admin portal page for each, a tick box, and terms explained in place. |
| **v26** | Get the money back | Enter the payment. Get the recall request to the bank, the facts for the IC3 complaint, and how long is left. |
| **v27** | On autopilot | Set up a daily or weekly check with one command. Get a one-page digest a non-specialist can read. The project grades itself every week on fresh attacks. |
| **v28** | Spot the hacker | Play a 60-second daily case in the browser. Run the same drill with a team from the command line. |
| **v29** | With half the logs | See measured accuracy when each log is missing, and exactly what Case Zero can't see. |
| **v30** | The flagship | One polished release: README, site, docs and demo that agree, with every number traced to a check. |

## Rules that hold for every version

* Standard library only at run time. Offline by default. Read-only against tenants. No autonomous response, and no AI deciding a verdict.
* Every version passes the full test suite, the three scoreboards, the dataset rebuild, the fuzzer and the scale benchmark.
* Published datasets and existing scenarios stay byte for byte.
* A synthetic result is called synthetic, on the site too.
* If a version misses its bar, the changelog says so.

## Bars

* **v21:** the story and the sample report load without the analysis engine. No horizontal scroll at 375 px. Keyboard and reduced-motion support.
* **v22:** every test fraud email is flagged and no ordinary business email in the test set is called fraud. Nothing in the email is opened or fetched.
* **v23:** with real-shaped session IDs, attacker actions are attributed even when the attacker shares the victim's IP address.
* **v24:** each new scenario is caught on every held-out seed with no innocent account flagged.
* **v27:** setup previews what it will schedule and changes nothing until told to.
* **v29:** the results are published whatever they are.

## Not in this plan

* A hosted service, accounts, or any upload of evidence.
* Automatic payment recall or containment. A person sends and runs everything.
* Claims about real-tenant accuracy. That needs real labelled incidents, which the project doesn't have. v29 lets a team grade Case Zero on its own.
