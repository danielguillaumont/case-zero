# Root cause and hardening

Every incident report ends with the question the board asks first: *how did this happen, and could it happen again?* From v18, Case Zero answers it from evidence.

## What it does

1. **Maps each serious finding to the control that blocks its technique.** A device code phish maps to "Block the device code flow". An adversary-in-the-middle sign-in maps to phishing-resistant MFA and token protection. An illicit consent grant maps to admin approval for app consent. The first control listed for a technique is the one that would have stopped the attack outright. The others limit the damage.
2. **Picks the root cause.** It is the control behind the earliest serious way in, which is usually the first sign-in finding. When there is no serious sign-in finding, as in consent phishing or a help desk call, it is the earliest serious technique.
3. **Checks the tenant's own settings, when they are in the evidence.** `case-zero collect` now also reads the Conditional Access policies, the authorization (consent) policy, the authentication methods policy and the security defaults setting into `evidence/TenantConfiguration/`. Each control is then marked:

| Status | Meaning |
|---|---|
| Gap confirmed | The export shows the control is missing. |
| Partly in place | The control exists but leaves people out, for example phishing-resistant MFA only for administrators. |
| In place | The control covers everyone. The report asks when it was turned on and who it excludes, because it didn't stop this attack. |
| Check by hand | The export can't show the setting: help desk call-back rules, Teams external access, outbound forwarding, PIM. Case Zero says so, never guesses. |

Only policies whose state is `enabled` count. Report-only and disabled policies are treated as absent, because they block nothing.

## Where it shows up

- **The report:** a "Root cause and what would have stopped it" section, with every control behind a finding, its status, what the tenant's settings show, how to close it and the accounts it would have protected. The other hardening checks follow.
- **`case.json`:** a `posture` object (schema 1.6) with `root_cause`, `controls` and `checks`.
- **The terminal:** `triage` prints the root cause under the verdict.

## Before an incident: `case-zero posture`

The same checks run on the configuration alone, with no logs:

```powershell
case-zero collect --tenant contoso.onmicrosoft.com --days 1
case-zero posture .\case-zero-collection\evidence
```

It accepts an evidence folder or ZIP that holds `TenantConfiguration/`, or that folder itself. It exits 1 when any gap is confirmed, so a scheduled run can alert on it, and `--json` prints the result for other tools.

## Permissions

Reading the settings needs `Policy.Read.All`, which `collect` now asks for. When the signed-in account can't read one, `collect` records it under `configuration.refused` in `collection.json` and carries on. The triage then marks those controls *check by hand*.

## The checks

| Control | What is read |
|---|---|
| Phishing-resistant MFA | A Conditional Access policy for all users that requires the built-in "Phishing-resistant MFA" authentication strength. |
| Managed devices or token protection | A policy that requires a compliant or hybrid-joined device, or token protection for sign-in sessions. |
| Block the device code flow | A blocking policy on the device code authentication flow. |
| Number matching with app and location | The Microsoft Authenticator settings that show the app name and location on each push. |
| MFA for every user and app | A policy for all users and all resources that requires MFA, or security defaults. |
| Block legacy authentication | A blocking policy on Exchange ActiveSync and other clients, or security defaults. |
| Admin approval for app consent | The permission grant policy that users are assigned in the authorization policy. |
| Limit Microsoft's developer tools | A policy that targets the Azure CLI, Azure PowerShell or the Graph tools. |
| Protect security info registration | A policy on the "Register security information" user action. |
| Protect device registration | A policy on the "Register or join devices" user action. |

Reading is all this does. Case Zero never changes a tenant.
