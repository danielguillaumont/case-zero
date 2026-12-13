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
| `device_registration` | 100 | 100.0% | 100.0% | 0 | 99.8% | 100.0% |
| `mailflow_backdoor` | 100 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `consentfix` | 100 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `helpdesk_vishing` | 100 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |

| Detection | Findings (medium+) | On attacker records | Precision | Cases it fired in |
|---|---:|---:|---:|---:|
| `evasion.audit_tampering` | 100 | 100 | 100.0% | 100 |
| `files.anonymous_sharing` | 100 | 100 | 100.0% | 100 |
| `google.account_security_changed` | 48 | 43 | 89.6% | 48 |
| `google.account_warning` | 41 | 41 | 100.0% | 41 |
| `google.app_mail_access` | 100 | 100 | 100.0% | 100 |
| `google.forwarding_out_of_domain` | 100 | 100 | 100.0% | 100 |
| `google.oauth_mail_grant` | 100 | 100 | 100.0% | 100 |
| `identity.app_credential_added` | 200 | 200 | 100.0% | 100 |
| `identity.backdoor_admin` | 100 | 100 | 100.0% | 100 |
| `identity.device_registered` | 200 | 200 | 100.0% | 100 |
| `identity.helpdesk_reset_takeover` | 100 | 100 | 100.0% | 100 |
| `identity.mfa_method_added` | 300 | 300 | 100.0% | 300 |
| `identity.mfa_swap` | 100 | 100 | 100.0% | 100 |
| `identity.oauth_consent` | 100 | 100 | 100.0% | 100 |
| `identity.privilege_change` | 100 | 100 | 100.0% | 100 |
| `mail.bulk_access_unfamiliar` | 700 | 700 | 100.0% | 700 |
| `mail.send_from_unfamiliar` | 500 | 500 | 100.0% | 400 |
| `mailbox.external_forwarding` | 200 | 200 | 100.0% | 200 |
| `mailbox.rule_in_place` | 100 | 100 | 100.0% | 100 |
| `mailbox.suspicious_inbox_rule` | 500 | 500 | 100.0% | 400 |
| `mailflow.inbound_connector` | 100 | 100 | 100.0% | 100 |
| `mailflow.transport_rule` | 100 | 100 | 100.0% | 100 |
| `okta.factor_added` | 72 | 72 | 100.0% | 72 |
| `okta.push_fatigue` | 100 | 100 | 100.0% | 100 |
| `signin.device_code_phish` | 200 | 200 | 100.0% | 200 |
| `signin.device_registration_service` | 100 | 100 | 100.0% | 100 |
| `signin.first_party_tool_abuse` | 100 | 100 | 100.0% | 100 |
| `signin.mfa_fatigue` | 100 | 100 | 100.0% | 100 |
| `signin.new_country` | 455 | 455 | 100.0% | 427 |
| `signin.scripted_client` | 688 | 688 | 100.0% | 619 |
| `signin.spray_success` | 100 | 100 | 100.0% | 100 |
| `signin.unfamiliar_infrastructure` | 834 | 834 | 100.0% | 787 |
| `teams.external_helpdesk_chat` | 300 | 300 | 100.0% | 100 |
| `web.phishing_click` | 302 | 300 | 99.3% | 202 |

Overall: victims caught 100.0%, finding precision 99.9%, attacker IPs found 99.9%, 0 innocent account(s) flagged.

Lookalike domains found in the money trail: 100 of 100.

Phishing clicks traced from browser and proxy logs: 300 of 300.

### Evasive attacker (v12)

`case-zero evaluate --evasive` replays every Microsoft 365 and Okta scenario as an attacker who has read the detections: every attacker address becomes a residential proxy in the victim's own country, every user agent becomes the victim's own browser, inbox rules get tidy names such as "Receipts", and the intrusion moves into office hours. What is left to catch is behaviour: a network the user has never used, the order of the actions and what they do. CI runs it on 100 seeds per scenario and fails below 90% of victims caught or on any innocent account flagged.

| Scenario | Cases | Victim caught | Victim confirmed | Innocent accounts flagged | Attacker records cited | Attacker IPs found |
|---|---:|---:|---:|---:|---:|---:|
| `clean` | 100 | n/a | n/a | 0 | n/a | n/a |
| `aitm` | 100 | 100.0% | 100.0% | 0 | 83.2% | 100.0% |
| `mfa_fatigue` | 100 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `oauth_consent` | 100 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `device_code` | 100 | 100.0% | 100.0% | 0 | 93.3% | 100.0% |
| `spray` | 100 | 100.0% | 100.0% | 0 | 46.2% | 100.0% |
| `app_persistence` | 100 | 100.0% | 100.0% | 0 | 66.7% | 100.0% |
| `aitm_spread` | 100 | 100.0% | 100.0% | 0 | 84.2% | 100.0% |
| `dormant_rule` | 100 | 100.0% | 0.0% | 0 | 100.0% | n/a |
| `okta_clean` | 100 | n/a | n/a | 0 | n/a | n/a |
| `okta_push` | 100 | 100.0% | 100.0% | 0 | 93.8% | 100.0% |
| `vendor_fraud` | 100 | n/a | n/a | 0 | n/a | n/a |
| `device_registration` | 100 | 100.0% | 100.0% | 0 | 87.5% | 100.0% |
| `mailflow_backdoor` | 100 | 100.0% | 100.0% | 0 | 83.3% | 100.0% |

Overall: victims caught 100.0%, finding precision 99.8%, attacker IPs found 100.0%, 0 innocent account(s) flagged.

The first run of this board found a gap. With the scripted client and hosting network hidden, `app_persistence` victims stayed at *likely*: 1% confirmed. v12 confirms an account when two different serious actions, such as adding itself as an app's owner and then a credential, come from one address it has never used. `dormant_rule` stays at *likely* by design, as on the standard board.

### Learned profiles (v13)

Every finding carries a calibrated confidence and every case lists leads: sessions no rule cited that the tenant's own profiles find very unusual ([model card](../../docs/model-card.md)). On the same held-out seeds:

| Board | Calibration error | Leads on real cases | Rule-blind leads on attacker activity | Victims reached with every rule off |
|---|---:|---:|---:|---:|
| Standard (1001-1100) | 4.5% | 1 (0 on attacker activity) | 99.9% of 978 | 67.2% |
| Noisy (2001-2050) | 4.0% | 278 (0 on attacker activity) | 63.1% of 754 | 65.5% |
| Evasive (1001-1100) | 4.7% | 1 (0 on attacker activity) | 99.8% of 597 | 45.1% |

The rules cite every attacker session in these cases, so what's left for leads is benign but unusual. On noisy tenants that is mostly the helpdesk password reset followed by MFA re-registration, about one lead per three cases. The rule-blind column is the measure of what the statistics add: with no rule at all, they still point at the attacker in most victims, and almost never at anyone else on tidy tenants.

`dormant_rule` stays at *likely* by design. The only evidence is a forwarding rule in the configuration export with no sign-in or creation record behind it, so Case Zero says the account was compromised at some point before the logs begin and doesn't claim more. It runs from v6 on, with message trace and configuration exports supplied for every scenario. From v7 the scoreboard also covers Google Workspace (`gws_*`), Microsoft 365 behind Okta (`okta_*`) and vendor impersonation from a lookalike domain (`vendor_fraud`, where no account is compromised and the check is that the lookalike lands in the money trail). From v8 every scenario also gets browser history or proxy logs, and the adversary-in-the-middle ones carry the phishing click and its email, so the scoreboard reports how many clicks were traced. The published dataset files are unchanged.

Running this scoreboard found a real gap, which v4 fixes. When an AiTM kit used a residential proxy, the sign-in was no longer flagged as hosting, and some victims stayed at *likely*. v4 adds a same-source chain to the verdict: a high-severity action from an address the user has never used, which also carried a flagged sign-in, confirms the account.

The same caveat as v1 applies. The generator and the detections share an author, so this measures robustness to variation, not real-world accuracy.
