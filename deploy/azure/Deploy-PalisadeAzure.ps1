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

az account show *> $null
if ($LASTEXITCODE -ne 0) { throw "Not signed in to Azure CLI. Run 'az login'." }

$RequiredFiles = @(
    "tls/server.crt",
    "tls/server.key",
    "tls/agent-ca.crt",
    "secrets/db-runtime.password",
    "secrets/db-owner.password"
)
foreach ($rel in $RequiredFiles) {
    $full = Join-Path $SecretsDir $rel
    if (-not (Test-Path $full)) { throw "Missing required file: $full" }
}

az group create --name $ResourceGroupName --location $Location --tags application=palisade environment=$EnvironmentName *> $null

if ($BuildImage) {
    $acrSku = if ($Protected) { "Premium" } else { "Basic" }
    if (-not $AcrName) {
        $AcrName = az deployment group create `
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
        az acr run --registry $AcrName --resource-group $ResourceGroupName `
            --file deploy/azure/acr-build.yaml --platform linux/amd64 `
            --set "TAG=$tag" --set "TARGET=distroless" .
    } finally {
        Pop-Location
    }
    $acrServer = az acr show -g $ResourceGroupName -n $AcrName --query loginServer -o tsv
    $digest = az acr repository show --name $AcrName --image "palisade-server:$tag" --query digest -o tsv
    $Image = "$acrServer/palisade-server@$digest"
}

if (-not $Image -or $Image.EndsWith(":latest") -or ($Image -notmatch "@sha256:[0-9a-f]{64}$")) {
    throw "Refusing unpinned image '$Image'. Production Azure deploys require an immutable @sha256:<64-hex> digest."
}

$pgAdminFile = Join-Path $SecretsDir "secrets/pg-bootstrap-admin.password"
if (-not (Test-Path $pgAdminFile)) {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    [Convert]::ToBase64String($bytes) | Set-Content -NoNewline -Path $pgAdminFile
}

$params = @(
    "location=$Location",
    "environmentName=$EnvironmentName",
    "image=$Image",
    "adminPublicHostname=$AdminHost",
    "agentPublicHostname=$AgentHost",
    "tlsProfile=$TlsProfile",
    "acrName=$AcrName",
    "keyVaultName=$KeyVaultName",
    "postgresAdminPassword=$((Get-Content -Raw $pgAdminFile).Trim())",
    "postgresRuntimePassword=$((Get-Content -Raw (Join-Path $SecretsDir 'secrets/db-runtime.password')).Trim())",
    "postgresOwnerPassword=$((Get-Content -Raw (Join-Path $SecretsDir 'secrets/db-owner.password')).Trim())",
    "tlsServerCertPem=$(Get-Content -Raw (Join-Path $SecretsDir 'tls/server.crt'))",
    "tlsServerKeyPem=$(Get-Content -Raw (Join-Path $SecretsDir 'tls/server.key'))",
    "agentClientCaCertPem=$(Get-Content -Raw (Join-Path $SecretsDir 'tls/agent-ca.crt'))"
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
az deployment group $subCmd `
    --resource-group $ResourceGroupName `
    --name "palisade-$EnvironmentName-stack" `
    --template-file (Join-Path $Here "main.bicep") `
    --parameters @params

if (-not $WhatIf -and -not $SkipVerify) {
    & (Join-Path $Here "Test-PalisadeAzure.ps1") -ResourceGroupName $ResourceGroupName -EnvironmentName $EnvironmentName
}
