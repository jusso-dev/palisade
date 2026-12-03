# Publish only trial outcomes. The guest's results tree contains signing and enrolment material.
param(
  [Parameter(Mandatory)][ValidateSet('commit', 'rollback')][string]$Trial,
  [Parameter(Mandatory)][string]$Out
)
$ErrorActionPreference = 'Stop'

"### Installed update ($Trial)`n" >> $env:GITHUB_STEP_SUMMARY
$junit = Join-Path $Out 'junit.xml'
if (Test-Path -LiteralPath $junit) {
  [xml]$report = Get-Content -LiteralPath $junit -Raw
  foreach ($case in $report.testsuites.testsuite.testcase) {
    if ($case.name -notin @('harness-setup', 'install', 'enrol', 'check-in', 'policy-delivery', "self-update-$Trial", 'uninstall')) { continue }
    $status = if ($case.SelectSingleNode('failure')) { 'failed' } elseif ($case.SelectSingleNode('skipped')) { 'skipped' } else { 'passed' }
    "- $($case.name) — $status" >> $env:GITHUB_STEP_SUMMARY
  }
}

$path = Join-Path $Out 'installed-update.json'
if (!(Test-Path -LiteralPath $path)) {
  'No rollout evidence was produced. See the build and harness steps.' >> $env:GITHUB_STEP_SUMMARY
  throw 'Missing installed-update.json'
}
$evidence = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
if ($evidence.last_phase -in @('staging', 'snapshotted', 'stopping_service', 'installing', 'verifying_commit',
                               'rolling_back', 'restoring_store', 'store_restored', 'committed', 'rolled_back', 'failed')) {
  "- Last transaction phase — $($evidence.last_phase)" >> $env:GITHUB_STEP_SUMMARY
}
if ($evidence.terminal -in @('succeeded', 'rolled_back', 'failed')) {
  "- Update history — $($evidence.terminal)" >> $env:GITHUB_STEP_SUMMARY
}
if ($evidence.commit_timeout -ceq 'self_tests') {
  '- Commit window expired with failed self-tests' >> $env:GITHUB_STEP_SUMMARY
}
if ($evidence.rollback_msi_exit -is [long] -and $evidence.rollback_msi_exit -ge 0 -and $evidence.rollback_msi_exit -le 65535) {
  "- Rollback msiexec exit — $($evidence.rollback_msi_exit)" >> $env:GITHUB_STEP_SUMMARY
}
if ($evidence.ring -in @('canary', 'early', 'broad')) {
  "- Rollout ring — $($evidence.ring)" >> $env:GITHUB_STEP_SUMMARY
}
if ($evidence.scenario -ne "self-update-$Trial" -or $evidence.result -ne 'passed') {
  throw "Missing passing self-update-$Trial evidence"
}
