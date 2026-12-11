#!/usr/bin/env pwsh
<#
.SYNOPSIS
    14-point post-deployment posture verification for Palisade on Microsoft Azure.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ResourceGroupName,
    [string]$EnvironmentName = "prod"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$script:Pass = 0
$script:Fail = 0

function Assert-Check([string]$Label, [bool]$Condition) {
    if ($Condition) {
        Write-Host "[PASS] $Label" -ForegroundColor Green
        $script:Pass++
    } else {
        Write-Host "[FAIL] $Label" -ForegroundColor Red
        $script:Fail++
    }
}

$pgName = az postgres flexible-server list -g $ResourceGroupName --query "[?starts_with(name, 'palisade-$EnvironmentName-pg-')].name | [0]" -o tsv
$stName = az storage account list -g $ResourceGroupName --query "[?starts_with(name, 'pal')].name | [0]" -o tsv
$adminApp = "palisade-$EnvironmentName-admin"
$agentApp = "palisade-$EnvironmentName-agent"

Assert-Check "1. PostgreSQL publicNetworkAccess == Disabled" ((az postgres flexible-server show -g $ResourceGroupName -n $pgName --query network.publicNetworkAccess -o tsv) -eq "Disabled")
Assert-Check "2. PostgreSQL require_secure_transport == ON" ((az postgres flexible-server parameter show -g $ResourceGroupName --server-name $pgName --name require_secure_transport --query value -o tsv).ToUpper() -eq "ON")
Assert-Check "3. PostgreSQL ssl_min_protocol_version >= TLSv1.2" ((az postgres flexible-server parameter show -g $ResourceGroupName --server-name $pgName --name ssl_min_protocol_version --query value -o tsv) -in @("TLSv1.2", "TLSv1.3"))
Assert-Check "4. PostgreSQL NSG enforces DenyOtherVnetInbound" ((az network nsg rule show -g $ResourceGroupName --nsg-name "palisade-$EnvironmentName-pg-nsg" -n DenyOtherVnetInbound --query access -o tsv) -eq "Deny")
Assert-Check "5. Private Endpoints NSG enforces DenyOtherVnetInbound" ((az network nsg rule show -g $ResourceGroupName --nsg-name "palisade-$EnvironmentName-pe-nsg" -n DenyOtherVnetInbound --query access -o tsv) -eq "Deny")
Assert-Check "6. Storage allowSharedKeyAccess == false" ((az storage account show -g $ResourceGroupName -n $stName --query allowSharedKeyAccess -o tsv) -eq "false")
Assert-Check "7. Storage allowBlobPublicAccess == false" ((az storage account show -g $ResourceGroupName -n $stName --query allowBlobPublicAccess -o tsv) -eq "false")
Assert-Check "8. Storage firewall defaultAction == Deny" ((az storage account show -g $ResourceGroupName -n $stName --query networkRuleSet.defaultAction -o tsv) -eq "Deny")
Assert-Check "9. Admin app pinned by @sha256 digest" ((az containerapp show -g $ResourceGroupName -n $adminApp --query "properties.template.containers[?name=='palisade-server'].image | [0]" -o tsv) -match "@sha256:")
Assert-Check "10. Agent app pinned by @sha256 digest" ((az containerapp show -g $ResourceGroupName -n $agentApp --query "properties.template.containers[?name=='palisade-server'].image | [0]" -o tsv) -match "@sha256:")
Assert-Check "11. Admin app allowInsecure == false" ((az containerapp show -g $ResourceGroupName -n $adminApp --query properties.configuration.ingress.allowInsecure -o tsv) -eq "false")
Assert-Check "12. Agent app TCP passthrough (mTLS)" ((az containerapp show -g $ResourceGroupName -n $agentApp --query properties.configuration.ingress.transport -o tsv).ToLower() -eq "tcp")
Assert-Check "13. Admin app Running" ((az containerapp show -g $ResourceGroupName -n $adminApp --query properties.runningStatus -o tsv) -eq "Running")
Assert-Check "14. Agent app Running" ((az containerapp show -g $ResourceGroupName -n $agentApp --query properties.runningStatus -o tsv) -eq "Running")

Write-Host "`nVerification summary: $script:Pass passed, $script:Fail failed."
if ($script:Fail -gt 0) { exit 1 }
