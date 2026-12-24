#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Idempotent PowerShell 7.3+ deployment script for Palisade on Microsoft Azure.
.DESCRIPTION
    Mirrors deploy/azure/deploy.sh for Windows, macOS, and Linux operators.
    Registers required providers, optionally packages a built palisade-server in ACR (-ServerBinary),
    enforces immutable @sha256 digest pinning, deploys the network and database from
    deploy/azure/main.bicep, runs the setup job in it (database logins, migrations, first
    administrator), deploys the apps, and runs Test-PalisadeAzure.ps1.
    -SkipSetup leaves the database alone.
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
    [string]$ServerBinary,
    [switch]$Protected,
    [switch]$WhatIf,
    [switch]$SkipSetup,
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

if ($ServerBinary) {
    $head = [byte[]]::new(20)
    $stream = [System.IO.File]::OpenRead((Resolve-Path $ServerBinary))
    try { $null = $stream.Read($head, 0, 20) } finally { $stream.Dispose() }
    if ([System.BitConverter]::ToString($head) -notmatch "^7F-45-4C-46-02-.*-3E-00$") {
        throw "$ServerBinary is not a Linux x64 program."
    }
    $acrSku = if ($Protected) { "Premium" } else { "Basic" }
    if (-not $AcrName) {
        $AcrName = Invoke-Az deployment group create `
            --resource-group $ResourceGroupName `
            --name "palisade-$EnvironmentName-acr" `
            --template-file (Join-Path $Here "acr.bicep") `
            --parameters environmentName=$EnvironmentName location=$Location skuName=$acrSku `
            --query properties.outputs.acrName.value -o tsv
    }
    $tag = (Get-FileHash -Algorithm SHA256 $ServerBinary).Hash.ToLower().Substring(0, 16)
    $context = Join-Path ([System.IO.Path]::GetTempPath()) "palisade-image-$([guid]::NewGuid())"
    New-Item -ItemType Directory $context | Out-Null
    try {
        Copy-Item $ServerBinary (Join-Path $context "palisade-server")
        Copy-Item (Join-Path $RepoRoot "packaging/server/Containerfile"), (Join-Path $Here "acr-build.yaml") $context
        Invoke-Az acr run --registry $AcrName --resource-group $ResourceGroupName --platform linux/amd64 `
            --file acr-build.yaml --set "TAG=$tag" $context
    } finally {
        Remove-Item -Recurse -Force $context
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

# Passwords that do not exist yet are generated.
$pgAdminFile = Join-Path $SecretsDir "secrets/pg-bootstrap-admin.password"
$firstAdminFile = Join-Path $SecretsDir "secrets/breakglass-admin.password"
foreach ($file in $pgAdminFile, $firstAdminFile) {
    if (Test-Path $file) { continue }
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    Set-PrivateContent $file ([Convert]::ToBase64String($bytes))
    Write-Host "wrote $file"
}

function Get-Secret([string]$Path) { (Get-Content -Raw $Path).Trim() }
$secretParams = [ordered]@{
    '$schema'      = "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#"
    contentVersion = "1.0.0.0"
    parameters     = [ordered]@{
        postgresAdminPassword   = @{ value = Get-Secret $pgAdminFile }
        firstAdminPassword      = @{ value = Get-Secret $firstAdminFile }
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

function Invoke-Stack([string]$Action, [string[]]$Extra) {
    Invoke-Az deployment group $Action `
        --resource-group $ResourceGroupName `
        --name "palisade-$EnvironmentName-stack" `
        --template-file (Join-Path $Here "main.bicep") `
        --parameters "@$secretFile" `
        --parameters @params @Extra
}

# Creates the database logins, the schema and the first administrator, from inside the network.
function Invoke-SetupJob([string]$job) {
    $api = "api-version=2024-03-01"
    $body = [System.IO.Path]::GetTempFileName()
    Set-Content -NoNewline -Path $body -Value "{}"
    try {
        $run = Invoke-Az rest --method post --url "https://management.azure.com$job/start?$api" --headers "Content-Type=application/json" --body "@$body" --query name -o tsv
    } finally {
        Remove-Item -Force $body
    }
    Write-Host "Setting up the database (job execution $run)..."
    $state = "Unknown"
    foreach ($try in 1..180) {
        $state = az rest --method get --url "https://management.azure.com$job/executions/${run}?$api" --query properties.status -o tsv 2>$null
        if ($state -in "Succeeded", "Failed", "Stopped", "Degraded") { break }
        Start-Sleep -Seconds 10
    }
    if ($state -ne "Succeeded") {
        throw "The setup job did not succeed ($state). The apps were not changed. Its log is in the workspace palisade-$EnvironmentName-logs, table ContainerAppConsoleLogs_CL, under $run."
    }
    Write-Host "The database is ready."
}

# Secrets go to az in a private file. On the command line, every local user
# could read them in the process list.
$secretFile = Join-Path ([System.IO.Path]::GetTempPath()) "palisade-params-$([guid]::NewGuid()).json"
try {
    Set-PrivateContent $secretFile ($secretParams | ConvertTo-Json -Depth 5)
    if ($WhatIf) {
        Invoke-Stack what-if @()
    } else {
        if (-not $SkipSetup) {
            # The apps cannot start before the setup job made their logins, so they come second.
            $group = Invoke-Az group show --name $ResourceGroupName --query id -o tsv
            $job = "$group/providers/Microsoft.App/jobs/palisade-$EnvironmentName-setup"
            try {
                Invoke-Stack create @("deploySetupJob=true", "deployApps=false") | Out-Null
                Invoke-SetupJob $job
            } finally {
                # The job's secrets include the database administrator's password, so it never stays.
                az resource delete --ids $job --api-version 2024-03-01 *> $null
                if ($LASTEXITCODE -ne 0) { Write-Warning "Delete the setup job yourself, it holds secrets: $job" }
            }
        }
        Invoke-Stack create @("--query", "properties.outputs")
    }
} finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $secretFile
}

if (-not $WhatIf -and -not $SkipVerify) {
    & (Join-Path $Here "Test-PalisadeAzure.ps1") -ResourceGroupName $ResourceGroupName -EnvironmentName $EnvironmentName
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
