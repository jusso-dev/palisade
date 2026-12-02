# Controlled process-start measurement on a disposable runner after the OS corpus harness.
[CmdletBinding()]
param(
    [string]$OutputFile = 'target/vm-results/hosted/recommend-capture.json'
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'Use native 64-bit pwsh on Windows.' }
$OutputFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFile)
if (Test-Path -LiteralPath $OutputFile) { throw 'Capture already exists. Supply a new output filename.' }
$triple = switch ($env:ARCH) {
    'x64' { 'x86_64-pc-windows-msvc' }
    'arm64' { 'aarch64-pc-windows-msvc' }
    default { throw 'Set ARCH to x64 or arm64.' }
}
$runtime = [Runtime.InteropServices.RuntimeInformation]
if ([string]$runtime::ProcessArchitecture -ne $env:ARCH -or $runtime::OSArchitecture -ne $runtime::ProcessArchitecture) {
    throw 'ARCH must match the native OS and PowerShell process architecture.'
}
$pal = (Get-Item -LiteralPath "target/$triple/release/pal.exe").FullName
$corpus = 'target/vm-results/hosted/corpus/work'
$anchors = (Get-Item -LiteralPath "$corpus/roots").FullName
$roots = @{system32=[Environment]::SystemDirectory;program_files=[Environment]::GetFolderPath('ProgramFiles')}
$catalogs = Join-Path $roots.system32 'CatRoot'
if (Test-Path -LiteralPath "$corpus/catroot") { $catalogs = (Get-Item "$corpus/catroot").FullName }
# The retained process handle identifies even a short-lived child without a PID lookup.
Add-Type -TypeDefinition @'
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class PilotProcess {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags,
                                                         StringBuilder path, ref int size);
    public static string Image(SafeProcessHandle process) {
        int size = 32768;
        var path = new StringBuilder(size);
        if (!QueryFullProcessImageNameW(process, 0, path, ref size))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return path.ToString();
    }
}
'@
$plan = 'crates/palisade-server/tests/fixtures/recommend/hosted-cohort.json'
$cohort = Get-Content -LiteralPath $plan -Raw -Encoding utf8 | ConvertFrom-Json
$locks = [Collections.Generic.List[IO.Stream]]::new()
$native = [ordered]@{}
$paths = [ordered]@{}
$events = [Collections.Generic.List[object]]::new()
$list = [IO.Path]::GetTempFileName()
try {
    foreach ($image in $cohort.images) {
        $path = (Get-Item -LiteralPath (Join-Path $roots[$image.root] $image.path)).FullName
        # Deny write/delete sharing from the first independent hash through all launches and inspection.
        $locks.Add([IO.File]::Open($path, 'Open', 'Read', 'Read'))
        $sha = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        $sig = Get-AuthenticodeSignature -LiteralPath $path
        $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
        $publisher = if ($sig.Status -eq 'Valid') {
            $sig.SignerCertificate.GetNameInfo('SimpleName', $false)
        }
        $tbs = if ($sig.Status -eq 'Valid') {
            $der = [System.Formats.Asn1.AsnReader]::new([ReadOnlyMemory[byte]]$sig.SignerCertificate.RawData, 'DER')
            $bytes = $der.ReadSequence().ReadEncodedValue().ToArray()
            [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
        }
        $native[$image.path] = @{
            path=$path; sha256=$sha; status=[string]$sig.Status; publisher=$publisher; tbs=$tbs
            catalog=($sig.SignatureType -eq 'Catalog'); product=$version.ProductName
            version=if ($version.FileVersion) {
                '{0}.{1}.{2}.{3}' -f $version.FileMajorPart,$version.FileMinorPart,$version.FileBuildPart,$version.FilePrivatePart
            }
        }
        $paths[$image.path] = $path
    }

    foreach ($phase in 'training','held_out') {
        foreach ($image in $cohort.images) {
            $path = $paths[$image.path]
            for ($i = 0; $i -lt $image.$phase; $i++) {
                $start = [Diagnostics.ProcessStartInfo]::new($path, $image.arguments)
                $start.UseShellExecute = $false
                $start.WorkingDirectory = [IO.Path]::GetDirectoryName($path)
                $start.EnvironmentVariables['DOTNET_CLI_TELEMETRY_OPTOUT'] = '1'
                $start.EnvironmentVariables['POWERSHELL_TELEMETRY_OPTOUT'] = '1'
                $start.RedirectStandardOutput = $true
                $process = [Diagnostics.Process]::Start($start)
                try {
                    $processPath = [PilotProcess]::Image($process.SafeHandle)
                    if ($processPath -ne $path) { throw "Unexpected launched image for $($image.path)." }
                    $time = $process.StartTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ')
                    $discard = $process.StandardOutput.ReadToEndAsync()
                    if (!$process.WaitForExit(30000)) { $process.Kill(); throw 'Timed out waiting for declared launch.' }
                    $null = $discard.GetAwaiter().GetResult()
                    if ($process.ExitCode -ne 0) { throw "Declared launch failed: $($image.path)" }
                    $events.Add(@{image=$image.path; phase=$phase; pid=$process.Id
                        process_path=$processPath; time=$time
                        sha256=$native[$image.path].sha256})
                } finally { $process.Dispose() }
            }
        }
    }

    [IO.File]::WriteAllLines($list, [string[]]$paths.Values)
    $identities = @(& $pal fileid inspect --json --tiers t0,t1,t2,t3,t5 --paths-from $list --anchor-dir $anchors --catroot $catalogs | ForEach-Object {
        $id = $_ | ConvertFrom-Json -AsHashtable
        $name = $cohort.images | Where-Object { $paths[$_.path] -eq $id.path }
        if (!$name -or $id.schema -ne 'fileid.v1') { throw 'Unexpected fileid record.' }
        if ($id.hashes.status -ne 'computed') { return } # All launches still count.
        if ($native[$name.path].sha256 -ne $id.hashes.value.sha256) { throw 'Identity does not match locked image.' }
        # Preserve the executable facts used by the recommender. Omit raw certificate chains,
        # imports, debug paths and error text from the public hosted evidence.
        $v = $id.pe.value.version
        $signing = $id.signing_state.value
        $signer = $signing.signer
        @{
            schema=$id.schema; path=$id.path
            hashes=@{status='computed'; value=@{sha256=$id.hashes.value.sha256; empty=$id.hashes.value.empty}}
            kind=@{status=$id.kind.status; value=@{content_kind=$id.kind.value.content_kind; pe_sub_kind=$id.kind.value.pe_sub_kind}}
            pe=@{status=$id.pe.status; value=@{is_kernel_driver=$id.pe.value.is_kernel_driver; version=@{
                product_name=$v.product_name; company_name=$v.company_name; file_version_quad=$v.file_version_quad
                product_version_quad=$v.product_version_quad; file_version=$v.file_version; product_version=$v.product_version
            }}}
            derived=@{effective_file_name=$id.derived.effective_file_name}; masquerade=@{score=$id.masquerade.score}
            signing_state=@{status=$id.signing_state.status; value=@{
                state=$signing.state; embedded=$signing.embedded; catalog=$signing.catalog
                signer=if ($signer) { @{source=$signer.source; publisher_name=$signer.publisher_name
                    product_name=$signer.product_name; leaf=@{tbs_hash_sha256=$signer.leaf.tbs_hash_sha256
                        extended_key_usage=$signer.leaf.extended_key_usage}} }
            }}
        }
    })
    if ($LASTEXITCODE -notin @(0,1)) { throw 'File inspection failed.' }
    $capture = [ordered]@{
        schema='palisade.recommend.hosted-capture.v2'
        plan_sha256=(Get-FileHash $plan).Hash.ToLowerInvariant()
        run_id=$env:GITHUB_RUN_ID; run_attempt=$env:GITHUB_RUN_ATTEMPT; revision=$env:GITHUB_SHA
        image_os=$env:ImageOS; image_version=$env:ImageVersion; arch=$env:ARCH
        roots=$roots; native=$native; events=$events; identities=$identities
    }
    $json = ($capture | ConvertTo-Json -Depth 100).Replace("`r`n", "`n")
    [IO.File]::WriteAllText($OutputFile, "$json`n")
    if ($env:GITHUB_ACTIONS -eq 'true') {
        foreach ($line in $json.Split("`n")) { Write-Output "recommend-capture: $line" }
        Write-Output "recommend-sha256: $((Get-FileHash $OutputFile).Hash.ToLowerInvariant())"
    }
} finally {
    foreach ($stream in $locks) { $stream.Dispose() }
    [IO.File]::Delete($list)
}
$env:PAL_RECOMMEND_CAPTURE = (Get-Item -LiteralPath $OutputFile).FullName
cargo test --locked -p palisade-server --lib recommend::routes::tests::hosted::replay_hosted_capture -- --exact --ignored --nocapture
exit $LASTEXITCODE
