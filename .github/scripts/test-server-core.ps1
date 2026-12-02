# Stage the package and tests for the disposable x64 hosted runner's local engine.
$ErrorActionPreference = 'Stop'
$inputDir = Join-Path $env:RUNNER_TEMP ('palisade-core-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $inputDir | Out-Null
try {
  foreach ($dir in 'current', 'next') {
    New-Item -ItemType Directory -Path (Join-Path $inputDir $dir) | Out-Null
    Copy-Item "target/dist/$dir/Palisade-*-x64.msi" (Join-Path $inputDir $dir)
  }
  Copy-Item packaging/wix/smoke-test.ps1, packaging/wix/server-core-test.ps1 $inputDir
  Copy-Item crates/palisade-fileid/tests/fixtures (Join-Path $inputDir 'fixtures') -Recurse
  $testDir = New-Item -ItemType Directory -Path (Join-Path $inputDir 'tests')
  $built = cargo build --locked --bin palisade-agent --bin palisade-server --bin xtask --message-format=json-render-diagnostics
  if ($LASTEXITCODE -ne 0) { throw 'guest executable build failed' }
  $built | ForEach-Object {
    $artifact = $_ | ConvertFrom-Json
    if ($artifact.reason -eq 'compiler-artifact' -and $artifact.executable) {
      Copy-Item -LiteralPath $artifact.executable $inputDir
    }
  }
  $built = cargo test --no-run --locked -p palisade-agent --tests --message-format=json-render-diagnostics
  if ($LASTEXITCODE -ne 0) { throw 'agent test build failed' }
  $built | ForEach-Object {
    $artifact = $_ | ConvertFrom-Json
    if ($artifact.reason -eq 'compiler-artifact' -and $artifact.profile.test -and $artifact.executable) {
      Copy-Item -LiteralPath $artifact.executable $testDir.FullName
    }
  }
  # These debug test executables use the host toolchain's C runtime.
  Copy-Item "$env:SystemRoot\System32\vcruntime140*.dll" $inputDir
  $image = (Get-Content -Raw .github/scripts/server-core-2022.image).Trim()
  $mount = "type=bind,source=$inputDir,target=C:\suite,readonly"
  foreach ($svcName in 'docker', 'com.docker.service') {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($null -ne $svc -and $svc.Status -ne 'Running') {
      Write-Output "Starting Windows service '$svcName' (was $($svc.Status))..."
      Start-Service -Name $svcName
    }
  }
  $dockerReady = $false
  for ($attempt = 0; $attempt -lt 30; $attempt++) {
    & docker --context default info *>$null
    if ($LASTEXITCODE -eq 0) {
      $dockerReady = $true
      break
    }
    Start-Sleep -Seconds 2
  }
  if (-not $dockerReady) {
    Get-Service -Name '*docker*' -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-String | Write-Output
    throw 'Docker daemon did not become ready at npipe:////./pipe/docker_engine'
  }
  docker --context default run --rm --isolation process --user ContainerAdministrator --mount $mount $image powershell.exe -NoLogo -NoProfile -NonInteractive -File C:\suite\server-core-test.ps1
  if ($LASTEXITCODE -ne 0) { throw "Server Core acceptance failed ($LASTEXITCODE)" }
} finally {
  Remove-Item -LiteralPath $inputDir -Force -Recurse
}
