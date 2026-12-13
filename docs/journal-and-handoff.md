# The case journal and hand-off files

## Journal

Responders need a record of what they did and decided, in order, that nobody can quietly rewrite later.

```powershell
case-zero journal add .\report --by "Dana" --kind action "Reset avery's password and revoked sessions"
case-zero journal add .\report --by "Sam" --kind decision "Treat the 2 Nov Lisbon sign-in as travel"
case-zero journal show .\report
case-zero journal verify .\report
```

Each entry is one line in `journal.jsonl` beside the report. Each entry carries:

- `seq`: a sequence number, with no gaps;
- `at`: the UTC time it was written;
- `by`: who wrote it;
- `kind`: `note`, `action`, `decision`, `handoff` or `evidence`;
- `text`: what happened, flattened to one line with control characters made visible;
- `case_sha256`: the fingerprint of the case it was written against;
- `prev`: the SHA-256 of the previous line.

The `prev` hash links each entry to the one before it. If anyone changes, removes, reorders or re-formats an earlier entry, every later link breaks. `journal verify` then names the first entry that doesn't fit, and `journal add` refuses to write past a broken chain.

The newest entry has no later link to break, so pin it. `journal add` prints each entry's hash, and the custody bundle records the last one.

The chain proves the journal wasn't edited afterwards. It doesn't prove who wrote each line. For that, run `case-zero bundle --sign-key`. The custody record pins the journal's entry count and last hash, so to forge history an attacker would also have to forge the signature. `bundle --verify` reports one of three states:

- "journal chain: ok";
- "has entries after bundling" (expected while work goes on; bundle again at hand-off);
- "broken".

**Two analysts.** Each analyst can work in their own copy of the report folder. `case-zero journal merge .\report .\sams-copy` takes the other copy's entries after the history the two share, and appends them re-chained. Each merged entry keeps its author, its time, and its original sequence number and hash, so nothing either analyst wrote is lost or reworded. Merging twice adds nothing.

## Hand-off files

Every triage now also writes three files for the platform your team already runs. They are built from `case.json` alone, and nothing is sent anywhere.

| File | Import it with |
|---|---|
| `misp.event.json` | MISP: Events, Import from, MISP JSON. Attributes are typed the MISP way (`ip-src`, `email-src`, `email-dst`, `url`, `domain`, `user-agent`, `text`). `to_ids` is set only on values that are safe to block, so it is never set on a tenant address. The event is unpublished, TLP:AMBER. |
| `thehive.alert.json` | TheHive 5: the request body for `POST /api/v1/alert`, with observables, severity from the worst verdict, and the verdict as the description. |
| `iris.case.json` | DFIR-IRIS: the case, its IOCs and its timeline (high and medium findings on affected accounts) in the API's field names. IRIS numbers IOC types and event categories separately for each installation, so the file names them, and your import script maps each name to that instance's ID. |

The IDs in these files are derived from the case fingerprint. Exporting the same case twice gives the same event and attribute UUIDs, so a re-import updates the earlier one instead of duplicating it.
