#Requires -Version 7.4
#Requires -RunAsAdministrator
# Build genuine N and N+1 releases from this commit, then drive one rollout.
param(
  [Parameter(Mandatory)][ValidateSet('commit','rollback')][string]$Trial,
  [Parameter(Mandatory)][string]$Out,
  [switch]$Disposable
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if (-not $IsWindows -or -not $Disposable) { throw 'Requires -Disposable on a fresh Windows guest' }
if ((Get-Service PalisadeAgent -ErrorAction SilentlyContinue) -or (Test-Path "$env:ProgramData\Palisade")) {
  throw 'Guest already has Palisade service or data'
}
$Out = [IO.Path]::GetFullPath($Out)
if (Test-Path $Out) { throw 'Choose a new results directory for each guest' }
$repo = (Resolve-Path "$PSScriptRoot/../..").Path
$head = git -C $repo rev-parse HEAD
$work = [IO.Directory]::CreateTempSubdirectory('palisade-update-').FullName
New-Item -ItemType Directory $Out | Out-Null
$oldTarget = $env:CARGO_TARGET_DIR
$env:CARGO_TARGET_DIR = Join-Path $work 'target'
$source = Join-Path $work 'src'
$guestResults = Join-Path $work 'guest-results'
$cert = $null
$pushed = $false

function Package([string]$Label) {
  $raw = Join-Path $work "$Label-raw"
  $dist = Join-Path $work $Label
  cargo xtask dist --out $raw
  $payload = @(Get-ChildItem $raw -Directory -Filter 'palisade-*')
  if ($payload.Count -ne 1) { throw "Expected one payload directory in $raw" }
  foreach ($exe in Get-ChildItem $payload[0].FullName -Filter '*.exe') {
    & $signTool sign /fd SHA256 /sha1 $cert.Thumbprint /s My $exe.FullName
  }
  cargo xtask dist --msi --from $payload[0].FullName --out $dist
  $msi = @(Get-ChildItem $dist -Filter 'Palisade-*.msi')
  if ($msi.Count -ne 1) { throw "Expected one MSI in $dist" }
  & $signTool sign /fd SHA256 /sha1 $cert.Thumbprint /s My $msi[0].FullName
}

try {
  git clone --local --no-hardlinks --no-checkout $repo $source
  git -C $source checkout --detach $head
  Push-Location $source
  $pushed = $true
  $arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
  $signTool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Directory |
    Where-Object Name -Match '^10\.' | Sort-Object { [version]$_.Name } -Descending |
    ForEach-Object { Join-Path $_.FullName "$arch\signtool.exe" } |
    Where-Object { Test-Path $_ } | Select-Object -First 1
  if (-not $signTool) { throw 'Windows SDK signtool.exe required' }
  # Match the installed publisher pin. Keep the ephemeral private key in this
  # user's store. Trust only its public certificate in this disposable guest.
  $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=Palisade Project, OU=VM trial $([guid]::NewGuid())" `
    -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy NonExportable -KeyAlgorithm RSA -KeyLength 3072 `
    -HashAlgorithm SHA256 -NotAfter (Get-Date).AddDays(1)
  $public = Join-Path $work 'trial.cer'
  Export-Certificate -Cert $cert -FilePath $public | Out-Null
  Import-Certificate -FilePath $public -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
  Package 'current'

  $manifest = Join-Path $source 'Cargo.toml'
  $text = [IO.File]::ReadAllText($manifest)
  $pattern = [regex]'(?m)(^\[workspace\.package\]\r?\nversion = ")(\d+\.\d+)\.(\d+)"'
  $match = $pattern.Match($text)
  if (-not $match.Success) { throw 'Expected a workspace release version' }
  $next = $match.Groups[2].Value + '.' + (1 + [int]$match.Groups[3].Value)
  [IO.File]::WriteAllText($manifest, $text.Replace($match.Value, $match.Groups[1].Value + $next + '"'))
  if ($Trial -eq 'rollback') {
    # Change only the health observation in the isolated N+1 source. The ETW
    # session continues to run and report its real events.
    $monitor = Join-Path $source 'crates/palisade-agent/src/telemetry/windows.rs'
    $text = [IO.File]::ReadAllText($monitor)
    $original = 'health_of(&self.counters, status)'
    if ($text.Split($original, [StringSplitOptions]::None).Count -ne 2) { throw 'Expected one ETW health observation' }
    [IO.File]::WriteAllText($monitor, $text.Replace($original,
      'health_of(&self.counters, Some(format!("EtwSessionLost (qualification): {status:?}")))'))
  }
  cargo update --workspace --offline
  Package 'next'
  try {
    cargo xtask vm hosted --disposable --scenario "self-update-$Trial" --current "$work/current" --next "$work/next" --out $guestResults
  } finally {
    # Keep only trial evidence and scenario outcomes. The guest tree holds
    # signing material, installer logs and the enrolment server's state.
    $evidence = Join-Path $guestResults 'installed-update.json'
    if (Test-Path -LiteralPath $evidence) { Copy-Item -LiteralPath $evidence -Destination $Out }
    $junit = Join-Path $guestResults 'junit.xml'
    if (Test-Path -LiteralPath $junit) {
      [xml]$report = Get-Content -LiteralPath $junit -Raw
      foreach ($node in $report.SelectNodes('//failure|//skipped')) { $node.RemoveAll() }
      $report.Save((Join-Path $Out 'junit.xml'))
    }
  }
} finally {
  if ($cert) {
    if (Test-Path "Cert:\LocalMachine\Root\$($cert.Thumbprint)") { Remove-Item "Cert:\LocalMachine\Root\$($cert.Thumbprint)" }
    Remove-Item $cert.PSPath -DeleteKey
  }
  try { if ($pushed) { cargo clean } } finally {
    if ($pushed) { Pop-Location }
    $env:CARGO_TARGET_DIR = $oldTarget
    Remove-Item -LiteralPath $work -Recurse -Force
  }
}
