# Collect the disposable runner's installation records after the native corpus harness.
$ErrorActionPreference = 'Stop'
$triple = if ($env:ARCH -eq 'arm64') { 'aarch64-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
$output = Join-Path $env:RUNNER_TEMP 'catalogue-inventory.jsonl'
$device = "gha-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT-$env:ARCH"
& "$PSScriptRoot/collect-windows-pilot.ps1" -DeviceId $device -OutputFile $output -Pal "target/$triple/release/pal.exe" -AnchorDir 'target/vm-results/hosted/corpus/work/roots'
Get-Content -LiteralPath $output -Encoding UTF8 | ForEach-Object { Write-Output "catalogue-observation: $_" }
# The collector accepts pal's partial-record exit code after checking the output.
# GitHub's PowerShell wrapper would otherwise propagate that last native exit code.
exit 0
