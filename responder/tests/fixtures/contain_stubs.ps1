$global:Calls = [System.Collections.Generic.List[string]]::new()
function Connect-MgGraph { $global:Calls.Add('Connect-MgGraph') }
function Connect-ExchangeOnline { $global:Calls.Add('Connect-ExchangeOnline') }
function Get-InboxRule { param($Mailbox) @([pscustomobject]@{Name=$env:CZ_RULE; Identity='rule-1'}, [pscustomobject]@{Name='Keep'; Identity='rule-2'}) }
function Get-Mailbox { param($Identity) [pscustomobject]@{ForwardingSmtpAddress=$env:CZ_FWD; ForwardingAddress=$null; DeliverToMailboxAndForward=$true} }
function Get-MailboxPermission { param($Identity) @() }
function Get-MgUserAuthenticationMethod { param($UserId) @() }
function Get-MgUserOauth2PermissionGrant { param($UserId, [switch]$All) @([pscustomobject]@{Id='g1'; ClientId='sp1'; ConsentType='Principal'}, [pscustomobject]@{Id='g2'; ClientId='other'; ConsentType='Principal'}) }
function Get-MgServicePrincipal { param($Filter) $global:Calls.Add("Get-MgServicePrincipal $Filter"); @([pscustomobject]@{Id='sp1'}) }
function Revoke-MgUserSignInSession { param($UserId) $global:Calls.Add("Revoke $UserId") }
function Update-MgUser { param($UserId, $PasswordProfile) $global:Calls.Add("Update-MgUser $UserId") }
function Read-Host { param($Prompt, [switch]$AsSecureString) ConvertTo-SecureString 'Temp-Pass-123!' -AsPlainText -Force }
function Remove-InboxRule { param($Identity, [switch]$Confirm) $global:Calls.Add("Remove-InboxRule $Identity") }
function Set-Mailbox { param($Identity, $ForwardingSmtpAddress, $DeliverToMailboxAndForward) $global:Calls.Add("Set-Mailbox $Identity") }
function Remove-MgOauth2PermissionGrant { param($OAuth2PermissionGrantId) $global:Calls.Add("Remove-Grant $OAuth2PermissionGrantId") }
function Remove-MailboxPermission { param($Identity, $User, $AccessRights, $InheritanceType, [switch]$Confirm) $global:Calls.Add("Remove-MailboxPermission $User $AccessRights") }
function Start-Transcript { param($Path) }
function Stop-Transcript { }
