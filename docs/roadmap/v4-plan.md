# Case Zero v4 plan

v3 answers one question well: *was this mailbox compromised?* v4 widens the answer to the questions an incident responder faces next. **Who else was hit? Is the attacker really gone? Can I prove it to the insurer?** It also closes the gaps an honest review of v3 turns up.

## Where v3 is weak

| # | Weakness | Why it matters |
|---|---|---|
| W1 | **Tradecraft coverage stops at 2024.** There is no detection for device-code phishing, which Microsoft and the CSA reported hitting hundreds of tenants in 2026. Password spray that ends in a success, credentials added to an app or service principal, anonymous SharePoint sharing links, and admin role or Conditional Access changes are also missed. | These are the techniques in current BEC cases. A responder that misses them returns a false "no evidence". |
| W2 | **One victim at a time.** v3 confirms the account it finds, but never pivots on the attacker's IPs, user agents, app IDs or sessions to find other accounts. It also doesn't follow internal phishing that the compromised mailbox sent to colleagues. | Real BEC is rarely one mailbox. The second and third victims are what turn a cleanup into a repeat incident. |
| W3 | **No way to prove the cleanup worked.** The remediation checklist says what to do, but nothing checks that it was done. | Insurers and owners ask "are we clean?" Today the honest answer is "probably". |
| W4 | **No tuning.** A company VPN, a known travel trip or a sanctioned automation account can't be marked as expected. | Without tuning, people work around false positives by ignoring the tool. |
| W5 | **The evaluation is circular.** Detections are graded only against our own generator, with fixed attacker infrastructure and timing. | Passing our own test proves little. Detections tuned to one generator overfit it. |
| W6 | **Outputs stop at HTML and JSON.** There's no timeline export for Timesketch, no indicator export for blocking, no one-page summary for the insurer, and `case.json` has no documented schema. | Responders work in other tools. The insurer wants one page, not twelve. |
| W7 | **Small rough edges.** An IP with an ASN but no name prints as `AS (AS64510)`. The dataset version and the case schema aren't tied together. | Polish matters in a report that someone hands to a client. |

## v4 milestones

Each milestone is one pull request with tests. Nothing merges unless CI is green and the grading suite still passes.

### M1. Precision: tuning and fixes (W4, W7)

* `--allow allow.toml`: known VPN egress ranges and ASNs, planned travel windows per user, and sanctioned automation accounts or app IDs. A suppressed finding is never deleted. It moves to a **Suppressed** section of the report together with the rule that suppressed it, so tuning stays auditable.
* Fix the IP label: show `AS64510`, not `AS (AS64510)`.
* `case.json` gets a `schema_version` and a JSON Schema in `docs/schema/`, validated in tests.

### M2. Current tradecraft (W1)

New detections, each with a synthetic scenario and benign look-alikes:

| Detection | Signal | Benign look-alike in the generator |
|---|---|---|
| `signin.device_code_phish` | A successful sign-in using the device code flow (`authenticationProtocol` / `originalTransferMethod` = `deviceCode`) from unfamiliar infrastructure | An admin signing in to Azure CLI from the office |
| `signin.spray_success` | Many accounts failing from one source, then a success from that same source | One user mistyping a password a few times |
| `identity.app_credential_added` | A secret or certificate added to an app or service principal, or a new app registration with mail scopes | A scheduled certificate rollover by the IT admin |
| `identity.privilege_change` | Admin role assignment, Conditional Access policy change or authentication-method policy change | A role change made by the usual admin from the office |
| `files.anonymous_sharing` | Anonymous or external sharing links created in bulk, or from an unfamiliar source | One link shared with a known partner |

Scenarios added: `device_code`, `spray`, `app_persistence`.

### M3. Blast radius (W2)

After the per-account triage, Case Zero pivots on every attacker indicator it has confirmed: IPs, user agents, OAuth app IDs and session IDs. It looks for any other account that touched them. It then follows internal phishing. That means mail the victim sent to colleagues during the attack window, and any of those colleagues who later signed in from attacker infrastructure. The report gets a **Blast radius** section: secondary victims with their own verdicts, recipients to warn, and the indicators that tie them together.

### M4. Verify the cleanup (W3)

`case-zero verify case.json <fresh evidence>` re-checks a closed case against new logs collected after remediation:

* each persistence item is gone: inbox rule removed, forwarding cleared, MFA method deleted, consent or app credential revoked;
* sessions were revoked (refresh tokens invalidated) after the last attacker activity;
* no attacker indicator appears after the remediation time.

The output is a pass or fail checklist with evidence, added to the report as **Remediation verified**.

### M5. Outputs people use (W6)

* `timeline.csv` in Timesketch's format (`message`, `datetime`, `timestamp_desc` and the fields behind them).
* `indicators.csv` plus a STIX 2.1 bundle of the confirmed indicators, ready to block.
* A one-page **Executive summary** at the top of the report: the verdict, the dates, the impact, actions taken and still open. It's written for the business owner and the insurer, and it prints on one page.

### M6. Honest evaluation (W5)

* The generator draws attacker infrastructure, user agents, timing and naming at random per seed. Grading runs on **held-out seeds** that the detections were never tuned on.
* A per-detection precision and recall scoreboard runs in CI and is written to the dataset datasheet.
* `bec-synth-v2` adds the M2 scenarios and blast-radius cases. v1 stays published unchanged.

## Out of scope for v4

* An LLM narrative. Every claim must stay traceable to a record, and v4's gaps are coverage and proof, not prose.
* Automatic remediation. Case Zero stays read-only, and it tells the responder what to run.
* A web UI. The single report file is the product.

## Order of work

M1 → M2 → M3 → M4 → M5 → M6. M1 first because tuning changes how every later detection is graded. M6 last so it grades the full v4 pack. Each milestone ships as a minor release (`v3.1` … `v3.6`), and the set ships as **v4.0.0**.

## Sources for the tradecraft in M2

* Microsoft Security Blog, "AI-enabled device code phishing campaign" (April 2026)
* Cloud Security Alliance research note, "OAuth device code phishing hits 340+ Microsoft 365 organizations" (March 2026)
* Microsoft Security Blog, "Email threat landscape" quarterly reports, Q1 to Q3 2026
