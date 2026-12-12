# Case Zero synthetic BEC dataset v1.0

Twelve labeled Microsoft 365 incident cases for testing business email compromise detection, with Windows endpoint timelines in some of them. There is no openly licensed, realistic BEC dataset, so this one is generated. Everything in it is synthetic, and it is released under **CC0-1.0**.

## What's in a case

```text
<scenario>-<seed>/
  evidence/
    SignInLogs/SignInLogs.json     Entra sign-ins, Microsoft Graph signIn shape (beta fields)
    AuditLogs/AuditLogs.json       Entra audit logs, Graph directoryAudit shape
    UnifiedAuditLog/UAL.json       Unified Audit Log AuditData records, Extractor-Suite shape
    Hayabusa/timeline.jsonl        (some cases) Hayabusa json-timeline alerts for three PCs
  ground_truth.json                labels: victim, technique, every attacker record ID,
                                   every benign look-alike record ID, IP context
```

Each tenant has 8 users at a small dental clinic and two weeks of activity. Office and home sign-ins, mail reads and sends, file access and routine directory changes make up the background. The attack is hidden inside it.

| Scenario | What the attacker does |
|---|---|
| `clean` | Nothing. Use these cases to measure false positives. |
| `aitm` | Adversary-in-the-middle phishing: a session replayed with a stolen token from hosting infrastructure, a hidden inbox rule moving payment mail to RSS Feeds, bulk mail reading, then invoice-fraud emails |
| `mfa_fatigue` | Nine MFA push prompts, one approved, a new Authenticator registration, then external forwarding |
| `oauth_consent` | The user consents to a malicious app with Mail.Read and Mail.Send, and the app bulk-reads mail. There is no attacker sign-in at all |

Even-seeded attack cases also carry a ransomware-precursor chain on one PC: encoded PowerShell, a download cradle, LSASS access, a new service, a logon with explicit credentials, and shadow copy deletion. Even-seeded clean cases carry only routine endpoint noise.

**Benign look-alikes** are labeled so false positives can be measured:

- an inbox rule that moves newsletters
- a genuine business trip to the US
- mistyped passwords
- an employee registering MFA from the office

## Labels

`index.csv` has one row per case: scenario, victim, technique, compromised host and record counts. `ground_truth.json` lists the record IDs of every attacker action (`malicious_record_ids`) and every benign look-alike (`benign_control_record_ids`) per log source, plus the attacker's persistence items, actions and first malicious sign-in.

## Integrity and reproducibility

`manifest.json` lists every file with its SHA-256. To check a copy:

```powershell
case-zero dataset --out datasets/bec-synth-v1 --verify
```

The dataset is fully reproducible. `case-zero dataset --out <folder> --seeds 3` with the generator version in the manifest rebuilds it byte for byte. More seeds give more cases.

## Safety

All IP addresses are in the RFC 5737 documentation ranges, and every domain ends in `.example`. All ASNs are in the private-use range. No real person, organization or network appears in the data.

## Baseline result: Case Zero 3.0.0.dev1

| Case | Technique | Endpoint | Verdict | Expected accounts and hosts confirmed | Other accounts flagged |
|---|---|---|---|---|---|
| clean-001 | none | none | no evidence | yes | 0 |
| clean-002 | none | benign | no evidence | yes | 0 |
| clean-003 | none | none | no evidence | yes | 0 |
| aitm-001 | AiTM session theft | none | confirmed | yes | 0 |
| aitm-002 | AiTM session theft | ransomware | confirmed | yes | 0 |
| aitm-003 | AiTM session theft | none | confirmed | yes | 0 |
| mfa_fatigue-001 | MFA fatigue | none | confirmed | yes | 0 |
| mfa_fatigue-002 | MFA fatigue | ransomware | confirmed | yes | 0 |
| mfa_fatigue-003 | MFA fatigue | none | confirmed | yes | 0 |
| oauth_consent-001 | OAuth consent grant | none | confirmed | yes | 0 |
| oauth_consent-002 | OAuth consent grant | ransomware | confirmed | yes | 0 |
| oauth_consent-003 | OAuth consent grant | none | confirmed | yes | 0 |

The generator and the detections were written by the same author, so a perfect score here shows the pipeline works end to end. It is not evidence of real-world accuracy. Results from other tools, and real incident data shared under appropriate terms, are what make this kind of benchmark meaningful.
