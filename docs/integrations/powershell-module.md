# PowerShell Administration Module (`Palisade`)

The `Palisade` PowerShell script module (`powershell/Palisade/`) gives Windows and cross-platform administrators an idiomatic, pipeline-native interface to the Palisade management REST API and the local `pal` CLI (#195).

## Compatibility and Architecture

- **Editions:** Windows PowerShell 5.1 (`Desktop`) and PowerShell 7.2+ (`Core`) on Windows, macOS, and Linux.
- **Pure script module:** No compiled binary dependencies and no `Add-Type` or `Invoke-Expression` calls, making the module compatible with **Constrained Language Mode (CLM)** once Authenticode-signed.
- **Direct REST API transport:** Administration cmdlets call the Palisade management REST API directly with streaming cursor pagination (`-All`), automatic retries on HTTP `429`/`503` honouring `Retry-After`, `Idempotency-Key` headers on mutations, and `Palisade-Request-Id` tracing.
- **Offline CLI bridge:** Local file inspection and offline policy testing cmdlets (`Get-PalFileInformation`, `Test-PalPolicy`, `Invoke-PalPolicyLint`, `Invoke-PalPolicyTest`, `Invoke-PalPolicySimulation`, `Get-PalLocalPolicy`, `Get-PalLocalEvent`) wrap the local `pal` binary with `--json` output and require no server connection.
- **Strict TLS verification:** HTTPS certificate validation is always enforced. Plain `http://` is rejected for all non-loopback hosts, and there is no switch to skip certificate checks.

## Installation

Copy `powershell/Palisade` into a directory on `$env:PSModulePath` (for example `$HOME\Documents\PowerShell\Modules\Palisade` on PowerShell 7 or `$HOME\Documents\WindowsPowerShell\Modules\Palisade` on Windows PowerShell 5.1), or import the manifest directly:

```powershell
Import-Module .\powershell\Palisade\Palisade.psd1
Get-Command -Module Palisade
```

For offline local helpers, ensure `pal` (`pal.exe` on Windows) is on `PATH`, or pass `-PalPath` / set `$env:PAL_CLI_PATH`.

## Authentication and SecretManagement Setup

### Interactive Bearer Token (`SecureString`)

```powershell
$token = Read-Host -AsSecureString -Prompt 'Enter Palisade API token'
Connect-Palisade -Server 'https://palisade.example.org' -Tenant 'default' -Token $token
Get-PalisadeConnection
```

`Get-PalisadeConnection` reports server, tenant, auth method, and `HasToken` without exposing the underlying secret.

### Storing Tokens in PowerShell SecretManagement

On Windows, configure the PowerShell `SecretManagement` module with a local encrypted vault extension (such as the standard `SecretStore` vault provider) so automation scripts never embed plaintext tokens:

```powershell
# One-time vault registration (install the SecretManagement module and your vault extension)
Register-SecretVault -Name LocalVault -ModuleName $vaultProviderModule -DefaultVault

# Store your token as a SecureString
$token = Read-Host -AsSecureString -Prompt 'Enter Palisade API token'
Set-Secret -Name 'Palisade.Prod' -Secret $token -Vault LocalVault

# Connect without prompting for the token
Connect-Palisade -Server 'https://palisade.example.org' -Tenant 'default' -UseSecretVault -Vault LocalVault -SecretName 'Palisade.Prod'
```

You can also save a freshly obtained session token directly during login by adding `-SaveToSecretVault`:

```powershell
Connect-Palisade -Server 'https://palisade.example.org' -DeviceCode -SaveToSecretVault -SecretName 'Palisade.Prod'
```

When `-UseSecretVault` is used and `SecretManagement` does not hold the requested secret, `Connect-Palisade` falls back in order to:

1. The `PAL_TOKEN` environment variable.
2. The `pal` CLI profile store (`%APPDATA%\Palisade\config.toml` / `$XDG_CONFIG_HOME/palisade/config.toml` and companion `credentials.toml`).

### Additional Connection Options

- `-Credential`: authenticates via `POST /api/v1/auth/login` using a `PSCredential`.
- `-DeviceCode`: runs the OAuth device-code flow.
- `-CertificateThumbprint`: attaches a client certificate from the local certificate store for mutual TLS.
- `-Proxy`: routes HTTPS traffic through an explicit corporate proxy.
- `Disconnect-Palisade`: calls `/api/v1/auth/logout` (unless `-LocalOnly` is passed) and clears the in-memory session.

## Constrained Language Mode (CLM) and Authenticode Signing

On hardened endpoints enforcing OS-native code integrity policies, PowerShell automatically runs unsigned scripts in **Constrained Language Mode**. To run the `Palisade` module under CLM:

1. **Sign every module file** with your organisation's code-signing certificate (including an RFC 3161 timestamp so signatures remain valid after certificate expiry):

```powershell
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Select-Object -First 1
$moduleRoot = '.\powershell\Palisade'

Get-ChildItem -Path $moduleRoot -Include '*.psd1', '*.psm1', '*.ps1', '*.ps1xml' -Recurse |
    Where-Object { $_.FullName -notlike '*\Tests\*' } |
    ForEach-Object {
        Set-AuthenticodeSignature `
            -FilePath $_.FullName `
            -Certificate $cert `
            -HashAlgorithm SHA256 `
            -TimestampServer 'http://timestamp.example.org/rfc3161'
    }
```

2. **Trust the signer** in the endpoint's Trusted Publishers store and in your Palisade / OS-native code integrity policy (publisher rule matching the signing certificate chain).
3. **Verify signatures** before distributing the module:

```powershell
Get-ChildItem -Path $moduleRoot -Include '*.psd1', '*.psm1', '*.ps1', '*.ps1xml' -Recurse |
    Where-Object { $_.FullName -notlike '*\Tests\*' } |
    Get-AuthenticodeSignature |
    Format-Table Path, Status, SignerCertificate
```

Because `Palisade.Format.ps1xml` uses `<PropertyName>` elements rather than inline script blocks, table views render cleanly under CLM without requiring script-block evaluation.

## Pipeline Examples and Safety Controls

### Previewing Changes with `-WhatIf` and `-Confirm`

Every mutating cmdlet implements `SupportsShouldProcess`. Destructive and high-impact operations (`Remove-*`, `Revoke-PalOverrideCode`, `Publish-PalPolicy`, `Restore-PalPolicyVersion`, `Invoke-PalComputerAction`, `Reset-PalApiClientSecret`, `Stop-PalJob`, `New-PalOverrideCode`) declare `ConfirmImpact = 'High'`:

```powershell
# Dry-run moving finance computers without sending any HTTP mutations
Get-PalComputer -All |
    Where-Object { $_.hostname -like 'FIN-*' } |
    Move-PalComputer -TargetGroupId $financeGroupId -WhatIf

# Dry-run publishing a policy
Publish-PalPolicy -PolicyId $policyId -Reason 'Monthly baseline release' -WhatIf
```

### Streaming Cursor Pagination and Raw JSON

Use `-All` to stream through every cursor page without buffering the entire fleet in memory. Stopping the pipeline early (for example with `Select-Object -First 20`) stops requesting further pages:

```powershell
Get-PalComputer -All -PageSize 200 |
    Where-Object { $_.quarantined -eq $true } |
    Select-Object device_id, hostname, last_seen
```

Pass `-Raw` on any cmdlet to obtain the unmodified JSON payload returned by the server or `pal` CLI:

```powershell
Get-PalPolicy -Id $policyId -Raw | Set-Content -Path '.\policy-backup.json' -Encoding UTF8
```

### Structured Error Handling

HTTP errors map to native PowerShell `ErrorCategory` values and include the server's RFC 7807 problem detail, missing permissions (if any), and `Palisade-Request-Id` in `$_.ErrorDetails.Message`:

| HTTP Status | PowerShell `ErrorCategory` |
| --- | --- |
| `400`, `422` | `InvalidArgument` |
| `401` | `AuthenticationError` |
| `403` | `PermissionDenied` |
| `404` | `ObjectNotFound` |
| `409` | `ResourceExists` (or `InvalidOperation` for precondition/revision conflicts) |
| `429` | `LimitsExceeded` (after automatic `Retry-After` retries) |

### Approval Workflow and Raw API Escape Hatch

```powershell
# Review open requests and approve those matching a vetted SHA-256
Get-PalRequest -Status 'open' -All |
    Where-Object { $_.sha256 -eq $approvedSha256 } |
    Approve-PalRequest -Comment 'Verified release artefact' -Resolution 'rule_hash' -WhatIf

# Call any newly introduced endpoint directly
Invoke-PalApi -Method GET -Path '/api/v1/about'
```

## Offline File Inspection and Policy Testing

These cmdlets wrap `pal` locally and do not require `Connect-Palisade`:

```powershell
# Inspect file identities directly from Get-ChildItem
Get-ChildItem -Path 'C:\Program Files\ExampleApp' -Filter '*.exe' -Recurse |
    Get-PalFileInformation |
    Format-Table

# Test local binaries against a policy file and show only denied files
Get-ChildItem -Path 'C:\Apps\*.exe' |
    Test-PalPolicy -Policy '.\policies\workstations.yaml' -Filter Denied

# Lint a policy in strict mode during CI or pre-commit checks
Invoke-PalPolicyLint -Path '.\policies\workstations.yaml' -Strict

# Simulate impact of a candidate policy against recorded events
Invoke-PalPolicySimulation `
    -BaselinePolicy '.\policies\current.yaml' `
    -CandidatePolicy '.\policies\proposed.yaml' `
    -EventsPath '.\telemetry\sample-events.jsonl'

# Inspect the local agent's cached policy and recent events
Get-PalLocalPolicy
Get-PalLocalEvent -Limit 25
```

## Running the Pester Test Suite

```powershell
Invoke-Pester -Path .\powershell\Palisade\Tests\Palisade.Tests.ps1 -Output Detailed
```

The repository also validates the manifest, approved verbs, comment-based help, `SupportsShouldProcess` / `ConfirmImpact` coverage, strict zero-TLS-bypass guarantees, and `Palisade.Format.ps1xml` well-formedness on every platform via `cargo test -p palisade-cli --test powershell_module`.

## Cmdlet Reference Summary

| Area | Cmdlets |
| --- | --- |
| **Connection** | `Connect-Palisade`, `Disconnect-Palisade`, `Get-PalisadeConnection` |
| **Computers** | `Get-PalComputer`, `Set-PalComputer`, `Move-PalComputer`, `Remove-PalComputer`, `Invoke-PalComputerAction`, `Get-PalEffectivePolicy` |
| **Groups** | `Get-PalGroup`, `New-PalGroup`, `Set-PalGroup`, `Remove-PalGroup`, `Copy-PalGroup`, `Get-PalGroupMember`, `Get-PalGroupSetting`, `Set-PalGroupSetting`, `Get-PalGroupMapping`, `New-PalGroupMapping`, `Set-PalGroupMapping`, `Remove-PalGroupMapping`, `Test-PalGroupMapping` |
| **Policies** | `Get-PalPolicy`, `New-PalPolicy`, `Set-PalPolicy`, `Remove-PalPolicy`, `Get-PalPolicyVersion`, `Compare-PalPolicy`, `Restore-PalPolicyVersion`, `Publish-PalPolicy`, `Export-PalPolicy`, `Import-PalPolicy` |
| **Rules & Rule Groups** | `Get-PalRule`, `New-PalRule`, `Set-PalRule`, `Remove-PalRule`, `Enable-PalRule`, `Disable-PalRule`, `Get-PalRuleHit`, `Find-PalMatchingRule`, `Get-PalRuleGroup`, `New-PalRuleGroup`, `Set-PalRuleGroup`, `Remove-PalRuleGroup`, `Add-PalRuleGroupMember`, `Remove-PalRuleGroupMember` |
| **Files** | `Get-PalFile`, `Find-PalFile`, `Set-PalFileState`, `Get-PalFileHistory`, `Test-PalHash` |
| **Requests** | `Get-PalRequest`, `Approve-PalRequest`, `Deny-PalRequest`, `Invoke-PalRequestAction` |
| **Governance** | `Get-PalException`, `New-PalException`, `Set-PalException`, `New-PalOverrideCode`, `Get-PalOverrideCode`, `Revoke-PalOverrideCode`, `Start-PalMaintenanceWindow`, `Stop-PalMaintenanceWindow` |
| **Events & Audit** | `Get-PalEvent`, `Receive-PalEvent`, `Get-PalAuditLog` |
| **Admin** | `Get/New/Set/Remove-PalUser`, `Get/New/Set/Remove-PalRole`, `Get/New/Set/Remove-PalRoleBinding`, `Get/New/Set/Remove-PalApiClient`, `Reset-PalApiClientSecret`, `Get/New/Set/Remove-PalWebhook`, `Test-PalWebhook` |
| **Jobs & Raw API** | `Get-PalJob`, `Wait-PalJob`, `Stop-PalJob`, `Invoke-PalApi` |
| **Offline Helpers** | `Get-PalFileInformation`, `Test-PalPolicy`, `Invoke-PalPolicyLint`, `Invoke-PalPolicyTest`, `Invoke-PalPolicySimulation`, `Get-PalLocalPolicy`, `Get-PalLocalEvent` |
