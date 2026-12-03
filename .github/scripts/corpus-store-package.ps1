# Fetch the signed Store framework distributed with the package manager.
# Only the reference harness reads it. No package registration is needed.
param([Parameter(Mandatory)][ValidateSet('x64', 'arm64')][string]$Arch)
$ErrorActionPreference = 'Stop'
$zip = Join-Path $env:RUNNER_TEMP 'corpus-frameworks.zip'
$source = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'corpus-store-source.json') | ConvertFrom-Json
Invoke-WebRequest -Uri $source.url -OutFile $zip
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $source.sha256) {
    throw 'Store framework archive checksum mismatch'
}
# osquery on hosted ARM64 returned empty hashes for the APPX on the runner
# work drive. Stage it on the system volume alongside the files it could hash.
$stage = Join-Path (Join-Path $env:SystemRoot 'Temp') ('palisade-corpus-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $stage
$package = Join-Path $stage "corpus-framework-$Arch.appx"
$archive = [IO.Compression.ZipFile]::OpenRead($zip)
try {
    $entry = $archive.GetEntry(($source.entry -f $Arch))
    [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $package)
} finally {
    $archive.Dispose()
    Remove-Item -LiteralPath $zip
}
Add-Content -LiteralPath $env:GITHUB_ENV -Value "PALISADE_CORPUS_APPX=$package" -Encoding utf8
