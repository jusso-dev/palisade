# Installs osquery on a disposable CI runner, for the OS-file corpus check
# only (#331): `cargo xtask gen-fileid-fixtures` uses its `hash`, `file` and
# `authenticode` tables as a third source, besides the OS tooling. osquery
# is never shipped with, or called from, the Palisade agent (#370).
#
# The release archive is pinned by version and SHA-256 (from the release's
# own published digests), downloaded over verified TLS, checked, and
# unpacked under RUNNER_TEMP. Nothing is installed system-wide: no service,
# no package. The path to osqueryi.exe goes to GITHUB_ENV as
# PALISADE_OSQUERY.
param(
    [Parameter(Mandatory = $true)][ValidateSet('x64', 'arm64')][string]$Arch
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$version = '5.24.1'
$archives = @{
    x64   = @{ Name = "osquery-$version.windows_x86_64.zip"; Sha256 = 'a71d6d3f57b9fb051988c341fd5186c548fcf83bc94f73cc2cc0a83d702391e9' }
    arm64 = @{ Name = "osquery-$version.windows_arm64.zip"; Sha256 = 'a14a5d605298eb1eee90c9df59da341114d8b1b2014b3cfe557fa66940a83c6f' }
}
$a = $archives[$Arch]
$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [System.IO.Path]::GetTempPath() }
$zip = Join-Path $temp $a.Name
$dest = Join-Path $temp 'osquery'

Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/osquery/osquery/releases/download/$version/$($a.Name)" -OutFile $zip
$actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $a.Sha256) {
    Remove-Item -LiteralPath $zip -Force
    throw "osquery archive checksum mismatch: expected $($a.Sha256), got $actual"
}
if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
Expand-Archive -LiteralPath $zip -DestinationPath $dest
Remove-Item -LiteralPath $zip -Force

$exe = Get-ChildItem -LiteralPath $dest -Recurse -Filter 'osqueryi.exe' | Select-Object -First 1
if (-not $exe) { throw "osqueryi.exe is not in the osquery $version archive" }
& $exe.FullName --version
if ($LASTEXITCODE -ne 0) { throw "osqueryi.exe --version exited $LASTEXITCODE" }
if ($env:GITHUB_ENV) {
    Add-Content -LiteralPath $env:GITHUB_ENV -Value "PALISADE_OSQUERY=$($exe.FullName)" -Encoding utf8
}
Write-Output "osquery $version ($Arch) at $($exe.FullName)"
