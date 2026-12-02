<#
  Run on a disposable, elevated Windows runner with the test-CA-signed MSI
  already produced by the sign-test job. Check offline callers first, then
  qualify scoped mutation against the loopback enrollment fixture.
#>
param([Parameter(Mandatory)] [string] $Dist)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$package = @(Get-ChildItem -LiteralPath $Dist -Filter 'Palisade-*-x64.msi')
if ($package.Count -ne 1) { throw 'Expected one signed x64 MSI' }
if (Get-Service PalisadeAgent -ErrorAction SilentlyContinue) { throw 'Requires a clean runner' }
if (Test-Path (Join-Path $env:ProgramData 'Palisade')) { throw 'Requires a guest without prior Palisade data' }
$msi = $package[0].FullName
$installed = $false
try {
    $setup = Start-Process msiexec.exe -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart', 'SKIP_ENROLL=1', 'MODE=audit') -Wait -PassThru
    if ($setup.ExitCode -ne 0) { throw "Install returned $($setup.ExitCode)" }
    $installed = $true
    & (Join-Path $PSScriptRoot 'test-diagnostics-callers.ps1')
} finally {
    if ($installed) {
        $removed = Start-Process msiexec.exe -ArgumentList @('/x', "`"$msi`"", '/qn', '/norestart') -PassThru -Wait
        if ($removed.ExitCode -ne 0) { throw "Fixture uninstall returned $($removed.ExitCode)" }
    }
}

$priorMsi = $env:PALISADE_TEST_DIAGNOSTICS_MSI
$env:PALISADE_TEST_DIAGNOSTICS_MSI = $msi
try {
    cargo test --locked -p xtask --bin xtask -- vm::hosted::diagnostics::signed_diagnostics --exact --ignored
    if ($LASTEXITCODE -ne 0) { throw 'Enrolled signed diagnostics qualification failed' }
} finally {
    $env:PALISADE_TEST_DIAGNOSTICS_MSI = $priorMsi
}
