# Reporting clocks, the review and ATT&CK

The technical report answers what happened. v19 adds what happens next: who must be told, by when, with what, and the post-incident review.

## `case-zero clocks`: every deadline, and the facts to file

```powershell
case-zero clocks .\report --aware 2026-12-13T09:00 --tz Europe/Paris --regimes gdpr,nis2,dora
case-zero clocks .\report --aware 2026-12-13T09:00Z --determined 2026-12-14T15:00Z --regimes sec,nydfs
```

It prints each deadline in your time zone with the hours left, writes `clocks.json`, and writes `notification-facts.md`, a fact sheet per regime. It exits 1 when a deadline has passed.

The moments that start the clocks are legal judgements, so you give them: `--aware` (became aware), `--determined` (the SEC materiality determination, or the NYDFS determination that a cybersecurity incident occurred), `--classified` (DORA classification as major, default `--aware`) and `--extortion-paid`. Case Zero never decides them.

| Regime | Report | Deadline | Source |
|---|---|---|---|
| GDPR, UK GDPR | Supervisory authority | 72 hours from awareness | Articles 33 and 34 |
| NIS2 | Early warning | 24 hours from awareness | Directive (EU) 2022/2555, Article 23 |
| | Incident notification | 72 hours from awareness | |
| | Final report | One month after the notification | |
| DORA | Initial notification | 4 hours from classification as major, no later than 24 hours from awareness (4 hours from a later classification) | Delegated Regulation (EU) 2025/301, Article 5 |
| | Intermediate report | 72 hours after the initial notification | |
| | Final report | One month after the latest intermediate report | |
| SEC | Form 8-K Item 1.05 | Four business days after the materiality determination, by 5:30 p.m. Eastern | 17 CFR 229.106, Form 8-K |
| NYDFS | Superintendent | 72 hours from the determination; extortion payments 24 hours, reasons 30 days | 23 NYCRR 500.17 |
| HIPAA | Individuals (and HHS for 500 or more) | 60 calendar days from discovery | 45 CFR 164.404 to 164.410 |

Calendar details that are easy to get wrong, each covered by a worked example in `tests/test_v19_clocks.py`:

- **DORA weekends and holidays.** A deadline on a weekend or bank holiday moves to 12:00 on the next working day, in your time zone. Give bank holidays with `--holiday 2026-12-25`. Credit institutions, central counterparties, trading venues and NIS2 essential or important entities get no extension on the initial and intermediate reports: add `--dora-strict`.
- **SEC business days** skip weekends and US federal holidays, computed with their observed-day rules. Eastern time follows the US daylight saving rules, so no time zone database is needed.
- **"One month"** keeps the day of the month, clamped to the month's end: 31 January plus one month is 28 February.

### The fact sheet

Each regime lists the facts its report needs, filled from the case:

* what happened, and when it started;
* which accounts, and what the attacker touched;
* who received the attacker's mail;
* whether it is still going on;
* what has been done, from the journal;
* the root cause, the indicators and the money at risk.

Every filled fact cites the records behind it. A fact the evidence can't support says so in bold, and so do the items only a person can supply, such as the categories of personal data or why the incident is material.

This is a calculator for the deadlines in the table, not legal advice. National transpositions, sector rules and contracts can add or shorten clocks.

## `case-zero review`: the post-incident review draft

```powershell
case-zero review .\report --verify .\after\verify.json
```

It writes `review.md`, aligned with NIST SP 800-61 Rev. 3, which organizes incident response around the CSF 2.0 functions. It contains:

- **An executive timeline**, running from the phishing page to the first attacker sign-in, persistence, collection, impact, the last attacker activity, detection, each response action in the journal and the cleanup check. Each row cites its records. Time to detect and time to first response are worked out from it.
- **The techniques**, the **root cause** and **what would have stopped it**.
- **CSF 2.0 Respond and Recover outcomes** (RS.MA, RS.AN, RS.CO, RS.MI, RC.RP, RC.CO), each marked *met*, *partial* or *open* from what the records show. For example, RS.AN-06 is met when the journal has entries, RS.AN-07 when a signed custody bundle exists, and RS.MI-02 when the cleanup check passed. Declaring the end of recovery stays open for a person.
- **The reporting deadlines**, from `clocks.json`, and questions for the review meeting.

## ATT&CK Navigator layer

Every triage now writes `attack-layer.json`, a layer for the MITRE ATT&CK Navigator. Each technique the case shows is scored 3 for a high finding, 2 for medium and 1 for low, with the detections, the accounts and the first time it was seen. A detection maps only to the techniques it is direct evidence of. Two detections map to none: text aimed at AI tools, and Hayabusa endpoint hits, which carry their own rule names.
