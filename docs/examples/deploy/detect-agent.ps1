#Requires -Version 5.1
<#
.SYNOPSIS
    Detection script for MDM rules, logon scripts, and configuration management.
.DESCRIPTION
    Exits 0 and writes a status line to stdout when PalisadeAgent is installed and its binary
    version is greater than or equal to -MinVersion; exits 1 otherwise.
#>
[CmdletBinding()]
param(
    [version]$MinVersion = [version]'0.1.0'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'SilentlyContinue'

$svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='PalisadeAgent'"
if (-not $svc -or -not $svc.PathName) {
    exit 1
}

$pathName = $svc.PathName.Trim()
if ($pathName.StartsWith('"')) {
    $endQuote = $pathName.IndexOf('"', 1)
    $exePath = if ($endQuote -gt 1) { $pathName.Substring(1, $endQuote - 1) } else { $null }
} else {
    $exePath = ($pathName -split '\s+')[0]
}

if (-not $exePath -or -not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
    exit 1
}

$info = (Get-Item -LiteralPath $exePath).VersionInfo
$installed = [version]$info.FileVersion
if ($installed -lt $MinVersion) {
    exit 1
}

Write-Output "Detected PalisadeAgent $installed at $exePath (state=$($svc.State))"
exit 0
