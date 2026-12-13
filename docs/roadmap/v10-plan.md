# Case Zero v10 plan: trusted enough to install, open enough to extend

v9 made Case Zero usable without a terminal and made every case feed the next one. Case Zero now answers the first-hour questions across Microsoft 365, Google Workspace and Okta, finds the click, follows the money, contains, drafts the letters, remembers decisions and shares attacker infrastructure across tenants.

v10 is about the last mile between a strong tool and the one people install first: teams must be able to add their own checks without forking, the numbers must hold up on messy tenants rather than tidy ones, the download must be easy to install and easy to trust, and the report and letters must work for every reader.

## Where v9 is weak

| # | Weakness | Why it matters |
|---|---|---|
| W1 | **Checks are closed.** A team that knows a pattern from its own incidents has to fork the code to add a check. | Every MSP has two or three patterns of its own. A tool that can't learn them gets replaced by a spreadsheet of hunting queries. |
| W2 | **The synthetic tenants are tidy.** Benign users travel a little, use one phone, and rarely share mailboxes. | Real tenants have carrier IP churn, VPN egress hopping, shared mailboxes, delegates, travel and scripted service accounts. False alarms there are what make a responder stop trusting a tool. |
| W3 | **Install and trust are manual.** A ZIP, an exe and a pyz with checksums. No package manager, no provenance, no software bill of materials. | Security teams are asked "where did this binary come from?" before they run anything on a customer laptop. |
| W4 | **The report is English and sighted-mouse first.** The letters are English only; the report has not been checked for keyboard and screen reader use. | Customers, staff and regulators read the letters. Responders use keyboards. Many small businesses don't work in English. |

## v10 milestones

Each milestone is one pull request with tests. Nothing merges unless CI, the grading suite, the held-out scoreboard and the scale benchmark all pass.

### M1. Your own checks, as data (W1)

* Custom checks are TOML files, not code: match events by log, operation and field conditions, optionally count them in a time window per account or IP, and set a severity, a phase and a plain-language summary with field placeholders.
* `case-zero triage --checks <folder>` loads them next to the built-in pack. Findings from custom checks are marked as such, cite their evidence like any other, and the pack hash in the report covers them.
* `case-zero checks test <folder>` runs each check against the examples it declares (an `expect` block with records that must and must not fire), so a team's checks are tested like the built-in ones.
* No code execution: the rule language is a fixed set of operators, parsed with `tomllib`.

### M2. Noisy tenants (W2)

* A noise layer for the synthetic generator, behind a flag so the published datasets stay byte for byte: carrier IP churn on phones, VPN egress hopping, a travelling executive, shared mailboxes and delegates, a scripted service account, and a helpdesk that resets passwords.
* The held-out scoreboard gains a noisy run, with the same thresholds: at least 95% detection and precision and zero innocent accounts flagged as compromised.
* Every false alarm the noise exposes is fixed in the detections or explained in the report's limits, not hidden.

### M3. Install it, trust it (W3)

* `pip install` from the release wheel, plus a winget manifest and a Homebrew formula in `packaging/` that point at the release assets and their checksums.
* Release builds get GitHub build provenance attestations and a CycloneDX software bill of materials. `case-zero --version --verbose` prints the build's commit and how to verify it.
* CI installs the wheel into a clean environment and runs the demo from it, next to the existing Windows executable check, so a packaging break is caught before a release.

### M4. Every reader (W4)

* The report passes keyboard and screen reader checks: landmarks, headings in order, labelled controls, visible focus, sufficient contrast in light and dark, and tables with headers. A test enforces the structural rules.
* Letters and the staff notice in English, French, Spanish and German (`letters --lang`), written as templates rather than machine translation, with dates and amounts in the reader's format.

## Out of scope for v10

* A hosted service or any cloud component. Unchanged.
* Running custom checks as code, or loading checks from the internet.
* Code signing certificates. Provenance attestations and checksums are the trust story for this release.
* Automatic remediation. Unchanged.
