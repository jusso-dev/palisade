#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Idempotent PowerShell 7.3+ deployment script for Palisade on Microsoft Azure.
.DESCRIPTION
    Mirrors deploy/azure/deploy.sh for Windows, macOS, and Linux operators.
    Registers required providers, optionally builds linux/amd64 in ACR via BuildKit,
    enforces immutable @sha256 digest pinning, deploys deploy/azure/main.bicep,
    and runs Test-PalisadeAzure.ps1.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ResourceGroupName,
    [string]$Location = "australiaeast",
    [string]$EnvironmentName = "prod",
    [Parameter(Mandatory)][string]$AdminHost,
    [Parameter(Mandatory)][string]$AgentHost,
    [Parameter(Mandatory)][string]$SecretsDir,
    [string]$Image = $env:PALISADE_AZURE_IMAGE,
    [string]$AcrName = $env:PALISADE_ACR_NAME,
    [string]$KeyVaultName = $env:PALISADE_KEY_VAULT_NAME,
    [ValidateSet("default", "asd-strict")][string]$TlsProfile = "default",
    [switch]$BuildImage,
    [switch]$Protected,
    [switch]$WhatIf,
    [switch]$SkipVerify
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path (Join-Path $Here "../..")

if ($Protected) { $TlsProfile = "asd-strict" }

# A native command that fails does not stop PowerShell by itself.
function Invoke-Az {
    & az @args
    if ($LASTEXITCODE -ne 0) { throw "az $($args[0..2] -join ' ') failed with exit code $LASTEXITCODE." }
}

# Creates a file only its owner can read (on Windows, the folder's ACL applies).
function Set-PrivateContent([string]$Path, [string]$Value) {
    $options = [System.IO.FileStreamOptions]::new()
    $options.Mode = [System.IO.FileMode]::Create
    $options.Access = [System.IO.FileAccess]::Write
    if (-not $IsWindows) {
        $options.UnixCreateMode = [System.IO.UnixFileMode]"UserRead, UserWrite"
    }
    $writer = [System.IO.StreamWriter]::new($Path, $options)
    try { $writer.Write($Value) } finally { $writer.Dispose() }
}

az account show *> $null
if ($LASTEXITCODE -ne 0) { throw "Not signed in to Azure CLI. Run 'az login'." }

$RequiredFiles = @(
    "tls/server.crt",
    "tls/server.key",
    "tls/root-ca.crt",
    "tls/agent-ca.crt",
    "tls/agent-ca.key",
    "tls/trust-set.bin",
    "secrets/db-runtime.password",
    "secrets/db-owner.password",
    "secrets/management-kek.key",
    "secrets/enrol-pepper.key",
    "secrets/escrow-kek.key",
    "secrets/policy-signing.key",
    "secrets/unlock-signing.key"
)
foreach ($rel in $RequiredFiles) {
    $full = Join-Path $SecretsDir $rel
    if (-not (Test-Path $full)) { throw "Missing required file: $full" }
}

foreach ($ns in "Microsoft.App", "Microsoft.DBforPostgreSQL", "Microsoft.Storage", "Microsoft.Network",
    "Microsoft.OperationalInsights", "Microsoft.Insights", "Microsoft.ContainerRegistry",
    "Microsoft.KeyVault", "Microsoft.ManagedIdentity") {
    $state = az provider show -n $ns --query registrationState -o tsv 2>$null
    if ($state -ne "Registered") {
        Write-Host "Registering provider $ns..."
        Invoke-Az provider register --namespace $ns --wait | Out-Null
    }
}

Invoke-Az group create --name $ResourceGroupName --location $Location --tags application=palisade environment=$EnvironmentName | Out-Null

if ($BuildImage) {
    $acrSku = if ($Protected) { "Premium" } else { "Basic" }
    if (-not $AcrName) {
        $AcrName = Invoke-Az deployment group create `
            --resource-group $ResourceGroupName `
            --name "palisade-$EnvironmentName-acr" `
            --template-file (Join-Path $Here "acr.bicep") `
            --parameters environmentName=$EnvironmentName location=$Location skuName=$acrSku `
            --query properties.outputs.acrName.value -o tsv
    }
    $sha = (git -C $RepoRoot rev-parse --short=7 HEAD 2>$null)
    if (-not $sha) { $sha = "local" }
    $tag = "0.1.0-$sha"
    Push-Location $RepoRoot
    try {
        Invoke-Az acr run --registry $AcrName --resource-group $ResourceGroupName `
            --file deploy/azure/acr-build.yaml --platform linux/amd64 `
            --set "TAG=$tag" --set "TARGET=distroless" .
    } finally {
        Pop-Location
    }
    $acrServer = Invoke-Az acr show -g $ResourceGroupName -n $AcrName --query loginServer -o tsv
    $digest = Invoke-Az acr repository show --name $AcrName --image "palisade-server:$tag" --query digest -o tsv
    $Image = "$acrServer/palisade-server@$digest"
}

if (-not $Image -or $Image.EndsWith(":latest") -or ($Image -notmatch "@sha256:[0-9a-f]{64}$")) {
    throw "Refusing unpinned image '$Image'. Production Azure deploys require an immutable @sha256:<64-hex> digest."
}

if ($Protected -and -not $KeyVaultName) {
    Write-Host "Provisioning purge-protected Azure Key Vault Premium..."
    $KeyVaultName = Invoke-Az deployment group create `
        --resource-group $ResourceGroupName `
        --name "palisade-$EnvironmentName-kv" `
        --template-file (Join-Path $Here "key-vault.bicep") `
        --parameters environmentName=$EnvironmentName location=$Location skuName=premium enablePurgeProtection=true `
        --query properties.outputs.keyVaultName.value -o tsv
}

$pgAdminFile = Join-Path $SecretsDir "secrets/pg-bootstrap-admin.password"
if (-not (Test-Path $pgAdminFile)) {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    Set-PrivateContent $pgAdminFile ([Convert]::ToBase64String($bytes))
}

function Get-Secret([string]$Path) { (Get-Content -Raw $Path).Trim() }
$secretParams = [ordered]@{
    '$schema'      = "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#"
    contentVersion = "1.0.0.0"
    parameters     = [ordered]@{
        postgresAdminPassword   = @{ value = Get-Secret $pgAdminFile }
        postgresRuntimePassword = @{ value = Get-Secret (Join-Path $SecretsDir "secrets/db-runtime.password") }
        managementKek           = @{ value = Get-Secret (Join-Path $SecretsDir "secrets/management-kek.key") }
        postgresOwnerPassword   = @{ value = Get-Secret (Join-Path $SecretsDir "secrets/db-owner.password") }
        tlsServerCertPem        = @{ value = Get-Secret (Join-Path $SecretsDir "tls/server.crt") }
        tlsServerKeyPem         = @{ value = Get-Secret (Join-Path $SecretsDir "tls/server.key") }
        agentClientCaCertPem    = @{ value = Get-Secret (Join-Path $SecretsDir "tls/agent-ca.crt") }
        enrolment               = @{ value = [ordered]@{
                rootCaCertPem       = Get-Secret (Join-Path $SecretsDir "tls/root-ca.crt")
                issuingCaKeyPem     = Get-Secret (Join-Path $SecretsDir "tls/agent-ca.key")
                trustSetBase64      = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes((Resolve-Path (Join-Path $SecretsDir "tls/trust-set.bin"))))
                pepper              = Get-Secret (Join-Path $SecretsDir "secrets/enrol-pepper.key")
                escrowKek           = Get-Secret (Join-Path $SecretsDir "secrets/escrow-kek.key")
                policySigningKeyPem = Get-Secret (Join-Path $SecretsDir "secrets/policy-signing.key")
                unlockSigningKeyPem = Get-Secret (Join-Path $SecretsDir "secrets/unlock-signing.key")
            }
        }
    }
}

$params = @(
    "location=$Location",
    "environmentName=$EnvironmentName",
    "image=$Image",
    "adminPublicHostname=$AdminHost",
    "agentPublicHostname=$AgentHost",
    "tlsProfile=$TlsProfile",
    "acrName=$AcrName",
    "keyVaultName=$KeyVaultName"
)

if ($Protected) {
    $params += @(
        "internalIngressOnly=true",
        "zoneRedundantContainerApps=true",
        "enablePrivateEndpoints=true",
        "postgresSkuName=Standard_D2ds_v4",
        "postgresSkuTier=GeneralPurpose",
        "postgresStorageSizeGB=128",
        "postgresBackupRetentionDays=35",
        "postgresGeoRedundantBackup=Enabled",
        "postgresHighAvailabilityMode=ZoneRedundant",
        "logRetentionInDays=365"
    )
}

$subCmd = if ($WhatIf) { "what-if" } else { "create" }
# Secrets go to az in a private file. On the command line, every local user
# could read them in the process list.
$secretFile = Join-Path ([System.IO.Path]::GetTempPath()) "palisade-params-$([guid]::NewGuid()).json"
try {
    Set-PrivateContent $secretFile ($secretParams | ConvertTo-Json -Depth 5)
    Invoke-Az deployment group $subCmd `
        --resource-group $ResourceGroupName `
        --name "palisade-$EnvironmentName-stack" `
        --template-file (Join-Path $Here "main.bicep") `
        --parameters "@$secretFile" `
        --parameters @params
} finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $secretFile
}

if (-not $WhatIf -and -not $SkipVerify) {
    & (Join-Path $Here "Test-PalisadeAzure.ps1") -ResourceGroupName $ResourceGroupName -EnvironmentName $EnvironmentName
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
