# With half the logs: 380 made-up incidents, seeds 1001 to 1020

Each row grades the same incidents with one kind of log taken away. All of them are synthetic.

| Logs you have | Stolen accounts found | At least flagged for a look | Innocent accounts accused | Missed most |
|---|---|---|---|---|
| Every log | 100.0% (340 of 340) | 100.0% | 0 | none |
| Only the last 7 days of sign-ins (free Entra ID) | 98.5% (335 of 340) | 98.5% | 0 | app_secret (5) |
| No mailbox-read records | 100.0% (340 of 340) | 100.0% | 0 | none |
| No message trace | 100.0% (340 of 340) | 100.0% | 0 | none |
| No Entra audit log | 99.1% (337 of 340) | 100.0% | 0 | app_persistence (3) |
| No Microsoft Graph activity | 100.0% (340 of 340) | 100.0% | 0 | none |
| No sign-in logs | 94.1% (320 of 340) | 94.1% | 0 | app_secret (20) |
| No Unified Audit Log | 91.8% (312 of 340) | 97.9% | 0 | aitm_spread (23), aitm (2), payroll_diversion (2) |
| Sign-in logs and nothing else | 78.5% (267 of 340) | 86.2% | 0 | aitm_spread (23), oauth_consent (20), dormant_rule (20) |

