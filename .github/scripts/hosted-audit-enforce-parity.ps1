# Run after the regular package suite uninstalls on the disposable x64 CI runner.
# Keep harness diagnostics local, including the harness's own failure summary.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$summary = $env:GITHUB_STEP_SUMMARY
$out = Join-Path $env:RUNNER_TEMP 'audit-enforce-parity'
New-Item -ItemType Directory -Path $out | Out-Null
$env:GITHUB_STEP_SUMMARY = Join-Path $out 'harness-summary.md'
cargo xtask vm hosted --current target/dist/current --next target/dist/next --disposable --scenario audit-enforce-parity --out $out *> "$out/harness.log"
$trialExit = $LASTEXITCODE
$junit = Join-Path $out 'junit.xml'
if (Test-Path -LiteralPath $junit) {
  [xml]$report = Get-Content -LiteralPath $junit -Raw
  foreach ($case in $report.testsuites.testsuite.testcase) {
    if ($case.name -notin @('harness-setup', 'install', 'enrol', 'check-in', 'audit-enforce-parity', 'uninstall')) { continue }
    $status = if ($case.SelectSingleNode('failure')) { 'failed' } elseif ($case.SelectSingleNode('skipped')) { 'skipped' } else { 'passed' }
    "- $($case.name) — $status" >> $summary
  }
  '' >> $summary
}
$evidence = Join-Path $out 'audit-enforce-parity.md'
if (!(Test-Path -LiteralPath $evidence)) {
  'Audit/Enforce parity (#71) produced no evidence. Both deny and allow pairs are unknown.' >> $summary
  exit 1
}
Get-Content -LiteralPath $evidence -Raw -Encoding utf8 >> $summary
exit $trialExit
