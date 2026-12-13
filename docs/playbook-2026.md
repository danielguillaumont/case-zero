# The 2026 playbook

Three intrusion patterns dominated Microsoft 365 incident response in 2025 and 2026, and none of them needs a fake login page. This page explains what each one leaves in the logs, how Case Zero recognizes it, what it ignores on purpose, and what to change afterwards.

## ConsentFix (first-party app abuse)

**What happens.** A lure page, often behind a fake "verify you are human" check, asks the victim to sign in to the Azure CLI on Microsoft's real login page. The browser then lands on a `localhost` address that holds an authorization code. The victim is told to paste that address back into the page. Microsoft's own apps are trusted in every tenant, so there is no consent prompt and nothing for an admin to approve. The attacker redeems the code and keeps the refresh token alive from their own server. Push Security named the technique in December 2025.

**What the logs show.**

* An interactive sign-in to *Microsoft Azure CLI* (app ID `04b07795-8ddb-461a-bbee-02f9e1bf7b46`), from the victim's own network and browser, with MFA. On its own, this looks entirely legitimate.
* Non-interactive sign-ins to the same app for the same user, from a different network, often with the same session ID. These are only in the **non-interactive** sign-in log, which most exports leave out.
* Mail read or sent through Microsoft Graph with the Azure CLI's app ID.

**The check.** `signin.first_party_tool_abuse` looks at Microsoft's developer tools: the Azure CLI, Azure PowerShell, Microsoft Graph Command Line Tools, Graph Explorer, Visual Studio and VS Code.

* **High:** a user who has not used the tool on three or more days from their own networks signs in to it, and within 24 hours the same app acts for them from a network they have never used.
* **Low:** a first sign-in that stays on the user's own network.
* **Quiet:** an engineer who uses the tool every day.

**Afterwards.** Revoke the user's sessions, because a password reset leaves the refresh token working. Then require assignment on the developer tools' service principals, so only the people you assign can sign in to them. The containment pack has the exact commands.

## Help desk social engineering

**What happens.** The attacker calls the organization's own help desk, posing as the employee: "new phone, locked out". The help desk resets the password and clears the MFA methods. Minutes later, the attacker signs in and registers their own phone. This is the pattern behind the Scattered Spider intrusions and the 2025 retail breaches.

**What the logs show.**

* *Reset user password* and *Admin deleted security info* in the Entra audit log. The administrator is the actor and the victim is the target.
* A successful sign-in as the victim, from a network the victim has never used.
* *User registered security info* from that same network.

**The check.** `identity.helpdesk_reset_takeover` fires when an admin resets a user, and within 24 hours that user signs in or registers MFA from a network that is new to them and is not the admin's own network. It is high, and it explains how MFA was bypassed. A routine reset, where the user signs in from the office and sets up their own phone again, stays quiet. The noisy test tenants include exactly that case.

**Afterwards.** Before any reset, the help desk should call back on the number on file or get a manager's approval. Use a Temporary Access Pass handed over in person.

## The fake help desk on Teams

**What happens.** Ransomware crews (Storm-1811, 3AM and others) flood a user's inbox with spam, then open a one-to-one Teams chat from their own tenant as "IT Help Desk" and offer to fix it. They then ask the user to approve a sign-in, install remote support software, or read out a code.

**What the logs show.** *ChatCreated* and *MessageSent* records in the Unified Audit Log with:

* `ParticipantInfo.HasForeignTenantUsers` set to true;
* `CommunicationType` set to `OneOnOne`;
* a member whose name or address claims to be the help desk, IT support or Microsoft.

**The check.** `teams.external_helpdesk_chat` is medium. It is the lure, not proof of compromise, so everyone it reached is listed with the verdict *possible*. A supplier chatting from its own tenant under its own name stays quiet, and so does your real help desk chatting from inside the tenant.

**Afterwards.** In Teams external access, allow only the domains you actually work with.

## Non-interactive and service principal sign-ins

`case-zero collect` writes three sign-in files: `SignInLogs.json` (interactive), `NonInteractiveSignInLogs.json` and `ServicePrincipalSignInLogs.json`.

* Token replay and refresh tokens mostly appear in the non-interactive log.
* An app credential that an attacker added is used in the service principal log.

The reader records each sign-in's kind as `signin_type`. A service principal sign-in has no user, so it names the application in `service_principal` instead. Exports from other tools that already include these logs are read the same way.

## Grading

Both attacks are synthetic scenarios: `consentfix` and `helpdesk_vishing`. Each ships with look-alikes that must stay quiet:

* `consentfix`: an engineer who uses the Azure CLI daily;
* `helpdesk_vishing`: a supplier's Teams chat and the internal help desk's own chat.

`case-zero evaluate` grades both on held-out seeds on the standard, noisy and evasive boards. On the evasive board, the attacker uses a residential address in the victim's own country and the victim's own browser.
