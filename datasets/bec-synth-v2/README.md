# Case Zero synthetic BEC dataset v2.0

Twenty-four labeled Microsoft 365 incident cases: every Case Zero scenario on seeds 1 to 3. Unlike [v1](../bec-synth-v1/README.md), the attacker's side of each case is **redrawn per seed**, so a detector can't pass by memorising one IP, user agent or rule name. Everything is synthetic, and the dataset is released under **CC0-1.0**. v1 stays published unchanged.

## What's in a case

The layout and label format match v1: `evidence/` in Extractor-Suite shape, `ground_truth.json` with every attacker and benign look-alike record ID, and `index.csv` with one row per case. `ground_truth.json` → `attack.variant` records what was redrawn.

| Scenario | What the attacker does |
|---|---|
| `clean` | Nothing. Use these cases to measure false positives. |
| `aitm` | Adversary-in-the-middle phishing: replayed session token, hidden inbox rule, bulk mail reading, invoice-fraud emails |
| `mfa_fatigue` | MFA push bombing, one approval, a new Authenticator registration, external forwarding |
| `oauth_consent` | Consent to a malicious app with mail scopes; the app reads mail with no attacker sign-in |
| `device_code` | Device code phishing through the Microsoft Authentication Broker, then mail collection and an anonymous sharing link |
| `spray` | Password spray across the tenant, one success, then fraud email from the account |
| `app_persistence` | A scripted client adds a credential and an owner to an app registration |
| `aitm_spread` | AiTM on one account, internal phishing, and a second account taken over behind a residential proxy |

## What is redrawn per seed

| Property | How |
|---|---|
| Infrastructure | Every attacker IP gets a new address in `198.18.0.0/15` with a new network name, private-use ASN and country. A third of hosting addresses become residential broadband, as kits that rent residential proxies do. Some draws land in the victims' own country. |
| Tooling | The attacker's user agent comes from a pool of HTTP libraries (axios, python-requests, Go, node-fetch, okhttp, httpx, curl) and real browser strings, since an AiTM proxy can relay the victim's own browser. |
| Timing | The whole intrusion moves by up to two and a half days, keeping its own order, so it can land in office hours, at night or on a weekend. |
| Naming | Inbox rules get a name from a pool that includes both meaningless names (`.`, `;`, `_`) and plausible ones (`Archive`, `Conversation sync`). |

Benign activity, including the look-alikes, is not touched.

## Integrity and reproducibility

```powershell
case-zero dataset --out datasets/bec-synth-v2 --verify
case-zero dataset --edition v2 --out <folder> --seeds 3   # rebuilds it byte for byte
```

## Safety

Tenant addresses are in the RFC 5737 documentation ranges, attacker addresses in the RFC 2544 benchmarking range, ASNs in the private-use range, and every domain ends in `.example`. No real person, organization or network appears in the data.

## Held-out scoreboard

`case-zero evaluate` generates fresh cases on seeds that no test uses, with every property above redrawn, triages them and grades the result against the ground truth. CI runs it on every change and fails below 95% detection, below 95% finding precision, below 95% of attacker IPs found, or on any innocent account flagged.

- *Victim caught*: the victim's verdict is confirmed or likely.
- *Precision*: the share of medium-or-higher findings that rest on at least one attacker record.
- *Attacker IPs found*: the share of the attacker's true IP addresses that end up in the case's indicators.
- *Attacker records cited*: the share of the attacker's records that some medium-or-higher finding cites. Spray is low by design: the failed attempts against other accounts are summarised, not cited one by one.

Seeds 1001-1100 (100 per scenario), attacker infrastructure, tooling, timing and naming redrawn per seed.

| Scenario | Cases | Victim caught | Victim confirmed | Innocent accounts flagged | Attacker records cited | Attacker IPs found |
|---|---:|---:|---:|---:|---:|---:|
| `clean` | 100 | n/a | n/a | 0 | n/a | n/a |
| `aitm` | 100 | 100.0% | 100.0% | 0 | 96.5% | 100.0% |
| `mfa_fatigue` | 100 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `oauth_consent` | 100 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `device_code` | 100 | 100.0% | 100.0% | 0 | 99.5% | 100.0% |
| `spray` | 100 | 100.0% | 100.0% | 0 | 46.2% | 100.0% |
| `app_persistence` | 100 | 100.0% | 100.0% | 0 | 99.3% | 100.0% |
| `aitm_spread` | 100 | 100.0% | 100.0% | 0 | 96.2% | 100.0% |
| `dormant_rule` | 100 | 100.0% | 0.0% | 0 | 100.0% | n/a |
| `gws_clean` | 100 | n/a | n/a | 0 | n/a | n/a |
| `gws_aitm` | 100 | 100.0% | 99.0% | 0 | 86.1% | 99.0% |
| `gws_oauth` | 100 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `okta_clean` | 100 | n/a | n/a | 0 | n/a | n/a |
| `okta_push` | 100 | 100.0% | 100.0% | 0 | 97.9% | 100.0% |
| `vendor_fraud` | 100 | n/a | n/a | 0 | n/a | n/a |

| Detection | Findings (medium+) | On attacker records | Precision | Cases it fired in |
|---|---:|---:|---:|---:|
| `files.anonymous_sharing` | 100 | 100 | 100.0% | 100 |
| `google.account_security_changed` | 48 | 43 | 89.6% | 48 |
| `google.account_warning` | 41 | 41 | 100.0% | 41 |
| `google.app_mail_access` | 100 | 100 | 100.0% | 100 |
| `google.forwarding_out_of_domain` | 100 | 100 | 100.0% | 100 |
| `google.oauth_mail_grant` | 100 | 100 | 100.0% | 100 |
| `identity.app_credential_added` | 200 | 200 | 100.0% | 100 |
| `identity.mfa_method_added` | 100 | 100 | 100.0% | 100 |
| `identity.oauth_consent` | 100 | 100 | 100.0% | 100 |
| `mail.bulk_access_unfamiliar` | 400 | 400 | 100.0% | 400 |
| `mail.send_from_unfamiliar` | 400 | 400 | 100.0% | 300 |
| `mailbox.external_forwarding` | 200 | 200 | 100.0% | 200 |
| `mailbox.rule_in_place` | 100 | 100 | 100.0% | 100 |
| `mailbox.suspicious_inbox_rule` | 400 | 400 | 100.0% | 300 |
| `okta.factor_added` | 72 | 72 | 100.0% | 72 |
| `okta.push_fatigue` | 100 | 100 | 100.0% | 100 |
| `signin.device_code_phish` | 100 | 100 | 100.0% | 100 |
| `signin.mfa_fatigue` | 100 | 100 | 100.0% | 100 |
| `signin.new_country` | 254 | 254 | 100.0% | 233 |
| `signin.scripted_client` | 311 | 311 | 100.0% | 311 |
| `signin.spray_success` | 100 | 100 | 100.0% | 100 |
| `signin.unfamiliar_infrastructure` | 557 | 557 | 100.0% | 557 |
| `web.phishing_click` | 302 | 300 | 99.3% | 202 |

Overall: victims caught 100.0%, finding precision 99.8%, attacker IPs found 99.9%, 0 innocent account(s) flagged.

Lookalike domains found in the money trail: 100 of 100.

Phishing clicks traced from browser and proxy logs: 300 of 300.

`dormant_rule` stays at *likely* by design. The only evidence is a forwarding rule in the configuration export with no sign-in or creation record behind it, so Case Zero says the account was compromised at some point before the logs begin and doesn't claim more. It runs from v6 on, with message trace and configuration exports supplied for every scenario. From v7 the scoreboard also covers Google Workspace (`gws_*`), Microsoft 365 behind Okta (`okta_*`) and vendor impersonation from a lookalike domain (`vendor_fraud`, where no account is compromised and the check is that the lookalike lands in the money trail). From v8 every scenario also gets browser history or proxy logs, and the adversary-in-the-middle ones carry the phishing click and its email, so the scoreboard reports how many clicks were traced. The published dataset files are unchanged.

Running this scoreboard found a real gap, which v4 fixes. When an AiTM kit used a residential proxy, the sign-in was no longer flagged as hosting, and some victims stayed at *likely*. v4 adds a same-source chain to the verdict: a high-severity action from an address the user has never used, which also carried a flagged sign-in, confirms the account.

The same caveat as v1 applies. The generator and the detections share an author, so this measures robustness to variation, not real-world accuracy.
