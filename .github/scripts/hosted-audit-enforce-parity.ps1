# Run on an x64 APPX test guest with no previous Palisade service installation.
# Keep raw harness diagnostics local. Emit the same scrubbed report to the log and job summary.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$summary = $env:GITHUB_STEP_SUMMARY
$out = Join-Path $env:RUNNER_TEMP 'audit-enforce-parity'
New-Item -ItemType Directory -Path $out | Out-Null
$env:GITHUB_STEP_SUMMARY = Join-Path $out 'harness-summary.md'
# This scenario installs one release and switches its signed policy in place.
$package = Join-Path $out 'package'
cargo xtask dist --msi --sign none --out $package
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo xtask vm hosted --current $package --next $package --disposable --scenario audit-enforce-parity --out $out *> "$out/harness.log"
$trialExit = $LASTEXITCODE
$junit = Join-Path $out 'junit.xml'
if (Test-Path -LiteralPath $junit) {
  [xml]$report = Get-Content -LiteralPath $junit -Raw
  foreach ($case in $report.testsuites.testsuite.testcase) {
    if ($case.name -notin @('harness-setup', 'install', 'enrol', 'check-in', 'audit-enforce-parity', 'uninstall')) { continue }
    $failure = $case.SelectSingleNode('failure')
    $status = if ($failure) { 'failed' } elseif ($case.SelectSingleNode('skipped')) { 'skipped' } else { 'passed' }
    $line = "- $($case.name) — $status"
    if ($failure) {
      # Failure messages can contain raw service logs. Only emit known categories.
      $reason = switch -Wildcard ($failure.GetAttribute('message')) {
        'selected trial needs a fresh guest*' { 'guest or server directory already provisioned' }
        'the dev server recorded no enrolment*' { 'enrolment timed out' }
        'the dev server recorded no check-in*' { 'check-in timed out' }
        'msiexec /i exited *' { 'installer returned a failure' }
        'missing enrolled service identity*' { 'enrolled identity unavailable' }
      }
      if ($reason) { $line += " ($reason)" }
    }
    Write-Output $line
    $line >> $summary
  }
  '' >> $summary
}
$evidence = Join-Path $out 'audit-enforce-parity.md'
if (!(Test-Path -LiteralPath $evidence)) {
  $line = 'Audit/Enforce parity (#71) produced no evidence. Both deny and allow pairs are unknown.'
  Write-Output $line
  $line >> $summary
  exit 1
}
$publicReport = Get-Content -LiteralPath $evidence -Raw -Encoding utf8
Write-Output $publicReport
$publicReport >> $summary
exit $trialExit
