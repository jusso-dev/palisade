# Run inside the Server Core guest with a read-only suite and a writable system drive.
$ErrorActionPreference = 'Stop'
Set-Location $env:SystemDrive\
$env:PATH = "$PSScriptRoot;$env:PATH"
$env:PALISADE_TEST_AGENT = Join-Path $PSScriptRoot 'palisade-agent.exe'
$env:PALISADE_TEST_FILEID_FIXTURES = Join-Path $PSScriptRoot 'fixtures'
$tests = @(Get-ChildItem "$PSScriptRoot\tests" -Filter '*.exe')
if ($tests.Count -eq 0) { throw 'missing agent test executables' }
foreach ($test in $tests) {
  Write-Host "Running $($test.Name) on Server Core"
  & $test.FullName --test-threads=4
  if ($LASTEXITCODE -ne 0) { throw "$($test.Name) failed ($LASTEXITCODE)" }
}
$current = Join-Path $PSScriptRoot 'current'
$next = Join-Path $PSScriptRoot 'next'
powershell.exe -NoProfile -NonInteractive -File "$PSScriptRoot\smoke-test.ps1" -Current $current -Next $next -Arch x64 -RequireServerCore2022 -ContainerLayer
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& "$PSScriptRoot\xtask.exe" vm hosted --disposable --server-exe "$PSScriptRoot\palisade-server.exe" --current $current --next $next --out C:\palisade-vm-results
exit $LASTEXITCODE
