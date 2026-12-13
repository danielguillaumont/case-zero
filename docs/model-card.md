# Model card: finding confidence and leads

Case Zero v13 adds two pieces of statistics on top of the rule pack. Both run on the responder's own machine, in the Python standard library, with nothing downloaded and nothing sent anywhere.

## 1. Finding confidence

**What it is.** A logistic regression that gives each finding a probability that it rests on attacker activity, with the inputs that raised it most. The report shows it next to each finding ("94% confident"), and `case.json` keeps the value, the reasons and the inputs.

**What it is not.** It never adds, removes or re-grades a finding, and the verdict doesn't read it. A finding the model doubts still appears with its full evidence. AGENTS.md rules out AI that changes detections, and this model can't.

**Inputs.** Eight behaviours that hold whether or not the attacker is careful, plus three of their pairings. There's no detection name and no IP address, so the model can't memorise the rule pack or the synthetic infrastructure:

| Input | Meaning |
|---|---|
| `high`, `medium` | The finding's severity |
| `after_access` | An action after sign-in (persistence, collection, exfiltration and similar) |
| `unfamiliar_address` | The address isn't familiar for this user at that moment |
| `hosting_network` | The address belongs to a hosting or VPN network |
| `session_bits` | How surprising the session is to this tenant's learned profiles and sequences, in tens of bits, capped at 3 |
| `other_high` | How many other high findings the account has (0 to 3) |
| `scripted_client` | The cited records came from a scripted client |
| `high_unfamiliar`, `high_session`, `other_high_unfamiliar` | The pairings that matter together |

**Training data.** Synthetic cases from `case-zero generate` on seeds 1 to 60, every scenario. A third of the Microsoft 365 and Okta cases are noisy tenants and a third use the evasive attacker, so the model doesn't learn that attackers are sloppy. A finding is labelled attacker activity when it cites at least one attacker record. The weights, the number of findings, the attacker share and the SHA-256 of the training rows are in [`responder/src/casezero/risk_model.json`](../responder/src/casezero/risk_model.json). Rebuild them with `python responder/tools/train_risk.py --seeds 1-60`.

**Evaluation.** Training seeds never overlap the held-out scoreboards (1001 and up, 2001 and up). `case-zero evaluate` reports the expected calibration error over every finding, which is the weighted gap between the stated confidence and how often findings at that confidence were really the attacker's. CI fails above 5% on the standard board. The current numbers are in the [datasheet](../datasets/bec-synth-v2/README.md#learned-profiles-v13).

**Limits.** The model is trained on synthetic tenants. On a real tenant its ranking holds up better than its exact percentages, so treat 94% as "very likely" and not as a measured rate. A tenant whose normal looks like an attack, such as admins working from hosting networks every day, will push confidence up; the allowlist is the place to say so.

## 2. Profiles, sequences and leads

**Profiles.** For each user, counts of hour of day (three-hour bins, UTC), network, country, browser or client, application and kind of action. They are smoothed toward the whole tenant (worth four of the user's own events), so a user with little history borrows the tenant's habits instead of making everything look new. Surprise is `-log2` of the smoothed probability, in bits.

**Sessions and sequences.** A session is a user's events from one address with no gap over 30 minutes. A first-order Markov model of kinds of action (sign-in, mail read, inbox rule, mail sent, app consent, MFA change and so on) is learned from every session in the tenant, with add-half smoothing.

**Session score.** How much more surprising the session's least usual event is than that user's average session, plus half the surprise of its distinct transitions.

**Leads.** Sessions that no medium or high finding cites and that score 14 bits or more, at most eight per case, each with the features and steps that drove the score. A lead is not a finding and changes no verdict.

**Evaluation.** The scoreboard reports two numbers. One is lead precision on real cases: how often a lead lands on attacker activity the rules didn't cite. The other is a rule-blind test: with every rule switched off, how many victims the profiles alone reach, and how precisely. The second is the honest measure of what the statistics add if a future attack gets past every rule.

**Limits.** Profiles learn from the same logs they score, attacker included. A long intrusion becomes part of "normal" over weeks; the rules, which don't learn, cover that case. Leads favour precision over reach by design.
