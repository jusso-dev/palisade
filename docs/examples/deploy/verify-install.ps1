#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Post-install verification script for the Palisade Windows agent.
.DESCRIPTION
    Checks service installation and recovery settings, protected ACLs on %ProgramData%\Palisade
    and HKLM\SOFTWARE\Palisade\Agent, agent status output, and confirms that no supplied secret
    values appear in the installer log (%WINDIR%\Temp\PalisadeAgentInstall.log by default).
#>
[CmdletBinding()]
param(
    [string]$LogPath = (Join-Path $env:WINDIR 'Temp\PalisadeAgentInstall.log'),
    [string[]]$SecretsToCheckNotInLog = @(),
    [switch]$ExpectGoldenImageSealed
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$failures = [System.Collections.Generic.List[string]]::new()
function Assert-Check {
    param([bool]$Condition, [string]$Message)
    if ($Condition) {
        Write-Output "[PASS] $Message"
    } else {
        Write-Warning "[FAIL] $Message"
        $failures.Add($Message)
    }
}

# 1. Service registration and running state
$svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='PalisadeAgent'"
Assert-Check ($null -ne $svc) 'PalisadeAgent service is registered'
if ($svc) {
    Assert-Check ($svc.StartMode -eq 'Auto') "PalisadeAgent StartMode is Auto (actual: $($svc.StartMode))"
    Assert-Check ($svc.State -eq 'Running') "PalisadeAgent is Running (actual: $($svc.State))"
    Assert-Check ($svc.StartName -eq 'LocalSystem') "PalisadeAgent runs as LocalSystem (actual: $($svc.StartName))"
}

# 2. Recovery configuration
$qfailure = (& sc.exe qfailure PalisadeAgent 2>&1) -join "`n"
Assert-Check ($qfailure -match 'RESET_PERIOD.*86400') 'PalisadeAgent failure reset period is 86400s'
Assert-Check ($qfailure -match 'RESTART -- Delay = 1000') 'PalisadeAgent restarts after 1s'

# 3. Protected data directory ACL
$dataDir = Join-Path $env:ProgramData 'Palisade'
Assert-Check (Test-Path -LiteralPath $dataDir -PathType Container) "Data directory exists: $dataDir"
if (Test-Path -LiteralPath $dataDir) {
    $acl = Get-Acl -LiteralPath $dataDir
    $allowedSids = @('S-1-5-18', 'S-1-5-32-544')
    $unexpected = $acl.Access | Where-Object {
        $sid = $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        $allowedSids -notcontains $sid
    }
    Assert-Check ($acl.AreAccessRulesProtected) "$dataDir has inheritance disabled (protected DACL)"
    Assert-Check (@($unexpected).Count -eq 0) "$dataDir grants access only to SYSTEM and Administrators"
}

# 4. Protected settings registry key ACL
$regPath = 'HKLM:\SOFTWARE\Palisade\Agent'
if (Test-Path -LiteralPath $regPath) {
    $regAcl = Get-Acl -LiteralPath $regPath
    $allowedSids = @('S-1-5-18', 'S-1-5-32-544')
    $unexpectedReg = $regAcl.Access | Where-Object {
        $sid = $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        $allowedSids -notcontains $sid
    }
    Assert-Check ($regAcl.AreAccessRulesProtected) "$regPath has inheritance disabled (protected DACL)"
    Assert-Check (@($unexpectedReg).Count -eq 0) "$regPath grants access only to SYSTEM and Administrators"
}

# 5. Golden image seal check (optional)
if ($ExpectGoldenImageSealed) {
    $sealFile = Join-Path $dataDir 'image.sealed'
    Assert-Check (Test-Path -LiteralPath $sealFile -PathType Leaf) "Golden image seal marker exists: $sealFile"
}

# 6. Agent --status check
if ($svc -and $svc.PathName) {
    $pathName = $svc.PathName.Trim()
    $exePath = if ($pathName.StartsWith('"')) {
        $pathName.Substring(1, $pathName.IndexOf('"', 1) - 1)
    } else {
        ($pathName -split '\s+')[0]
    }
    if (Test-Path -LiteralPath $exePath -PathType Leaf) {
        $statusOutput = & $exePath --status 2>&1
        Assert-Check ($LASTEXITCODE -eq 0) "palisade-agent --status succeeded (exit $LASTEXITCODE)"
    }
}

# 7. Log secret hygiene check
if ($SecretsToCheckNotInLog.Count -gt 0 -and (Test-Path -LiteralPath $LogPath -PathType Leaf)) {
    $logText = Get-Content -LiteralPath $LogPath -Raw
    foreach ($secret in $SecretsToCheckNotInLog) {
        if ($secret) {
            Assert-Check (-not $logText.Contains($secret)) "Secret value does not appear in $LogPath"
        }
    }
}

if ($failures.Count -gt 0) {
    Write-Error "Verification failed with $($failures.Count) error(s)."
    exit 1
}

Write-Output 'All Palisade post-install verification checks passed.'
exit 0
