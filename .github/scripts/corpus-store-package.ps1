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
$package = Join-Path $env:RUNNER_TEMP "corpus-framework-$Arch.appx"
$archive = [IO.Compression.ZipFile]::OpenRead($zip)
try {
    $entry = $archive.GetEntry(($source.entry -f $Arch))
    [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $package, $true)
} finally {
    $archive.Dispose()
    Remove-Item -LiteralPath $zip
}
Add-Content -LiteralPath $env:GITHUB_ENV -Value "PALISADE_CORPUS_APPX=$package" -Encoding utf8
