# Security policy

Case Zero reads attacker-controlled log content, so parser and report bugs can matter.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: **Security → Report a vulnerability** on this repository. Do not open a public issue.

Include the Case Zero version (`case-zero --version`), the input type, and a minimal file that reproduces the problem. Remove real tenant data first: synthetic files from `case-zero generate` are usually enough to show the issue.

You'll get a reply within a week. Fixes ship as a patch release with credit, if you want it.

## Scope

In scope: anything that lets a crafted log file, Sigma rule, custom check or journal crash Case Zero, exhaust memory, read or write files outside the evidence and output folders, run code, or inject script or misleading content into the HTML report. Wrong verdicts on real data are welcome too, as ordinary issues.

## Supported versions

Only the latest 15.x release gets security fixes. Case Zero v2, the SOC simulator under `backend/` and `frontend/`, is archived and unsupported.
