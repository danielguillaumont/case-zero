# Threat model

Case Zero reads evidence from a tenant that an attacker controlled, often while they still control it. Assume whoever wrote those logs knows Case Zero, has read this file and wants one of three things:

1. **Hide.** A verdict of "no evidence" when there was an intrusion.
2. **Mislead.** A wrong account, a wrong time or a wrong fix in the report, so the responder cleans the wrong thing.
3. **Attack the responder.** Run code, write files, read files or take over the browser or terminal on the machine where Case Zero runs.

Case Zero never runs anything from the evidence. Detection is evaluation of recorded events. Containment scripts are written for a person to read and run; Case Zero never runs them.

## Inputs and what protects them

| Input | Comes from | Threats | Defences | Tested by |
|---|---|---|---|---|
| Evidence ZIP | Extractor-Suite, Purview, the user | Path traversal (`../`, `C:\`, absolute paths), symlinks, zip bombs, lying size headers | Unsafe names refused, special entries skipped, entry count, total size and per-entry ratio capped, bytes counted as written | `test_ingest.py`, fuzzer ZIP rounds |
| JSON, NDJSON and CSV logs | The tenant | Huge files and lines, deep nesting, wrong types, invalid UTF-8, duplicate or conflicting records | Streaming readers with size, line and record limits; parsers reject records that don't fit and say why; duplicates counted; conflicting record IDs reported in the trust section | `test_reader.py`, `test_trust.py`, fuzzer |
| Browser history (SQLite) | The user's device | Malformed or crafted databases, non-UTF-8 text | Opened read-only from a private copy with `immutable=1`; size and visit caps; undecodable text marked, unreadable files skipped with a reason | `test_click.py`, `test_fuzz_regressions.py` |
| Text inside records (rule names, user agents, display names, URLs) | The attacker, directly | Terminal escape sequences, bidirectional overrides, zero-width characters, spreadsheet formulas, HTML and script, look-alike scripts, prompt injection | One sanitiser (`safe_text`) used by the CLI, report, letters, exports, hunting queries and containment pack; HTML escaped and served with a strict CSP; CSV cells that start a formula are quoted; mixed-script and hidden-character names become `evasion.hidden_text` findings; rule names that can't be shown faithfully go to manual steps | `test_hostile_text.py`, `test_exports.py` |
| Missing or altered logs | The attacker, with admin rights | Audit switched off, retention cut, a mailbox's records removed, timestamps moved | `evasion.audit_tampering`; the trust section ("Can these logs be trusted?") reports tampering, conflicting IDs, impossible timestamps, a mailbox gone quiet and coverage gaps next to attacker activity; the verdict says when the evidence was tampered with; `triage --strict` exits 3 | `test_trust.py`, `test_beyond_mailbox.py` |
| An attacker who avoids the obvious | The attacker | Residential proxies in the victim's country, the victim's own browser, tidy rule names, office hours | Detections rest on behaviour the attacker can't avoid (a network the user never used, the sequence of actions, what a rule or connector does), measured by `evaluate --evasive` in CI with at least 90% of victims caught and no innocent account flagged | `test_evasive.py`, CI scoreboard |
| Text aimed at AI tools | The attacker, in any log field | Prompt injection that steers an assistant reading the case into calling it clean | `evasion.ai_injection` finding and trust issue; log text defanged and fenced as untrusted before any model sees it; `mcp` is read-only and `ask` answers are checked against the evidence in code | `test_ask.py` |
| A model's answer | `case-zero ask` | Invented records, misquoted values, unsupported claims | Every citation must exist, every quoted value must be in a cited record, every claim must cite; failures are marked and set exit code 1; nothing a model writes reaches the report, verdict or `case.json`; remote endpoints need `--allow-remote` | `test_ask.py` |
| Custom checks (TOML) | The user's team | Code execution, regular expressions that stall | Checks are data and never run code; patterns that can backtrack catastrophically are refused | `test_checks.py` |
| Intel feeds and allowlists | The user's team, other cases | Poisoned indicators that hide or frame accounts | Every suppression is listed in the report with the rule that caused it; a feed can add a finding, which names the feed entry, and never removes one | `test_allowlist.py`, `test_intel.py` |
| Local app uploads | The browser | Cross-site requests, DNS rebinding, oversized uploads | Bound to 127.0.0.1; random token on every request; foreign `Host` headers refused; 200 MB cap; reports served with a CSP that blocks network access | `test_app.py` |
| Graph, Okta and Google collection | Remote APIs | Token theft, writes to the tenant | Read-only scopes; device code sign-in; tokens kept in memory only | `test_collect.py` |

## The software supply chain

* Workflow actions are pinned by commit, and Dependabot proposes updates.
* CodeQL scans Python, JavaScript and the workflows on every pull request. OpenSSF Scorecard runs weekly.
* The responder has no runtime dependencies beyond the Python standard library.
* Every release carries SHA-256 checksums, a CycloneDX bill of materials and GitHub build provenance attestations.
* The `.pyz` is reproducible. Rebuild it from the tag with `SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) python responder/scripts/build_pyz.py` after writing the release's `_build.py`, and compare the hash with `SHA256SUMS`. CI checks on every pull request that two builds match byte for byte.

## Fuzzing

`responder/tools/fuzz.py` mutates real-format evidence from every log family, values and raw bytes, and pushes it through ingest, triage, the report, exports, hunting queries and the containment pack, plus mutated ZIP archives through the extractor. Anything but a clean refusal fails CI and the input is uploaded as an artifact. Each crash it has found is kept as a regression test in `test_fuzz_regressions.py`.

## Out of scope

* An attacker who controls the machine Case Zero runs on.
* Logs that were rewritten perfectly and consistently at the source by Microsoft, Google or Okta. Case Zero reports what the evidence shows and says what it can't determine.
* Denial of service by evidence that is merely large: limits stop the run with a clear error instead of exhausting memory.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
