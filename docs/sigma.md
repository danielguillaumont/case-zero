# Sigma rules

[Sigma](https://github.com/SigmaHQ/sigma) is the shared format for detection rules. Case Zero runs Sigma rules for Microsoft 365, Entra ID and Okta against the raw records in the evidence, offline, and refuses every rule it can't evaluate exactly, naming the reason.

```powershell
case-zero sigma check .\rules            # which rules run, which are refused, and why
case-zero triage .\export.zip --sigma .\rules
```

## Matches inform; they never decide

A Sigma match becomes a **low** finding called `Sigma: <rule title>`, citing the record it matched. Its `facts` keep the rule's own level, ID and file. Low findings never move a verdict.

Community rules are written for other tenants and are often noisy. In testing, the SigmaHQ rule "Sign-ins from Non-Compliant Devices" matched 40 to 72 sign-ins in every synthetic tenant, clean ones included. If a rule's matches could drive the verdict, a clean tenant would come back "likely compromised". So matches point an analyst at records, and the verdict stays with the tested rule pack.

To make a pattern count toward the verdict, write it as a [custom check](../README.md#your-own-checks). A custom check carries examples that must and must not fire, and `case-zero checks test` proves them.

## What runs

Log sources:

- `product: m365` runs against the Unified Audit Log.
- `product: azure` with `service: signinlogs` runs against the Entra sign-in export.
- `product: azure` with `service: auditlogs` runs against the Entra audit export.
- `product: okta` runs against the Okta System Log.

Search identifiers can be a map, a list of maps, or a list of keywords. Values support `*` and `?` wildcards, `null`, numbers and booleans.

These modifiers are supported: `contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `exists`, `lt`, `lte`, `gt` and `gte`. A regular expression that could backtrack catastrophically is refused.

Conditions support `and`, `or`, `not`, parentheses, and `1 of` or `all of` a pattern or `them`.

**Fields.** Field names are matched without regard to case. A Log Analytics `properties.` prefix is dropped. A few Log Analytics column names map to exactly one export field:

| Rule says | Case Zero reads |
|---|---|
| `ResultType` | `status.errorCode` |
| `ResultDescription` | `status.failureReason` |
| `ClientApp` | `clientAppUsed` |
| `Username` | `userPrincipalName` |
| `OperationName` | `activityDisplayName` |

## What is refused, and why

- **Log sources Case Zero doesn't read**, such as the Azure Activity Log, Identity Protection risk detections, PIM, AWS and GCP.
- **Google Workspace rules.** These expect Google Cloud Logging field names, but Case Zero reads the Reports API export, whose fields differ.
- **Rules written for another log schema.** Many SigmaHQ cloud rules name fields that the exports Case Zero reads don't have. Examples are Defender for Cloud Apps alert fields (`eventSource`, `eventName`) and Activity Log fields (`properties.message`). A rule is also refused when it compares a whole object (Graph's `status`, `deviceDetail`) to a single value. Running such a rule would quietly never match, which reads as "nothing found".
- **Syntax Case Zero doesn't evaluate**, such as correlations, aggregations (`|` in a condition), other modifiers, YAML anchors, aliases, tags and multi-document files.

Loading a rule never runs code. The YAML reader is a strict subset written for Sigma rules: it refuses anchors, aliases, tags and flow mappings. On the SigmaHQ rules it reads, it gives the same result as a full YAML parser.

## The SigmaHQ cloud rules

CI fetches SigmaHQ's `rules/cloud` at a pinned commit and runs `case-zero sigma check --strict` on every change. `--strict` fails if any rule is refused for its syntax, and passes if every refusal is about log sources or fields. Results at commit `97a340da`:

| | Rules |
|---|---|
| Run exactly | 29 |
| Refused: log source not in the evidence | 135 |
| Refused: Google Cloud Logging fields | 10 |
| Refused: fields from another log schema | 52 |
| Refused: syntax | 0 |

The 29 rules that run include "Multifactor Authentication Interrupted", which fires on the MFA fatigue scenario. They also include "Change to Authentication Method", which fires on the routine MFA registrations in every tenant. Neither one changes a verdict.

SigmaHQ's rules are under the Detection Rule License. Case Zero doesn't ship them. You point `--sigma` at your own copy.
