# The OS's own answers for the OS-file corpus (#331). `cargo xtask
# gen-fileid-fixtures` runs this with Windows PowerShell 5.1 and compares
# each value with `pal fileid inspect`.
#
#   -Action anchors   -Out <dir>
#       Exports every certificate in the machine's trusted root store to
#       <dir>\<thumbprint>.cer, so pal can trust what the OS trusts.
#   -Action reference -List <file> -Out <file> -Work <dir>
#       For each path in -List (one per line), writes one JSON object per
#       line to -Out:
#         path, sha256 and sha1 (Get-FileHash);
#         sig_status, sig_type and signer_thumb (Get-AuthenticodeSignature);
#         file_ver, prod_ver (the fixed version info), original, company,
#           product, description, internal ([System.Diagnostics.FileVersionInfo]);
#         has_mui: a language resource satellite exists, from which the OS
#           reads the version strings;
#         signtool: the exit code of `signtool verify /pa /a /all`, or null
#           when the SDK's signing tool is not installed;
#         msi: the Property table's identity properties of a .msi (Windows
#           Installer automation), or null;
#         ci: the Authenticode and page hashes the code integrity policy
#           cmdlets write for a PE file, or null for other files.
#       -Work holds copies of the PE files for the policy cmdlets, which
#       scan a folder; copies keep every byte, so every hash is the same.
param(
    [Parameter(Mandatory = $true)][ValidateSet('anchors', 'reference')][string]$Action,
    [Parameter(Mandatory = $true)][string]$Out,
    [string]$List,
    [string]$Work
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$utf8 = New-Object System.Text.UTF8Encoding $false

if ($Action -eq 'anchors') {
    New-Item -ItemType Directory -Force -Path $Out | Out-Null
    $n = 0
    foreach ($c in Get-ChildItem -Path Cert:\LocalMachine\Root) {
        [System.IO.File]::WriteAllBytes((Join-Path $Out ("{0}.cer" -f $c.Thumbprint.ToLowerInvariant())), $c.RawData)
        $n++
    }
    Write-Output "exported $n trusted roots"
    exit 0
}

# Use the same OS package APIs as the fileid integration suite. Read the
# publisher and name independently from the archive the CLI is inspecting.
Add-Type -Path (Join-Path $PSScriptRoot '../../../crates/palisade-fileid/tests/fixtures/package/PalisadePackageId.cs')
Add-Type -AssemblyName System.IO.Compression.FileSystem
function PackageFamily([string]$path) {
    $archive = [System.IO.Compression.ZipFile]::OpenRead($path)
    try {
        $stream = $archive.GetEntry('AppxManifest.xml').Open()
        try {
            $reader = [System.Xml.XmlReader]::Create($stream)
            try {
                $xml = New-Object System.Xml.XmlDocument
                $xml.XmlResolver = $null
                $xml.Load($reader)
                $id = $xml.DocumentElement.Identity
                [PalisadePackageId]::Family($id.Name, $id.Publisher)
            } finally { $reader.Dispose() }
        } finally { $stream.Dispose() }
    } finally { $archive.Dispose() }
}

# CERT_SIGNATURE_HASH_PROP_ID returns the hash of the to-be-signed certificate
# computed by Crypt32 with that certificate's signature digest algorithm.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
public static class CorpusCertificate {
    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CertGetCertificateContextProperty(IntPtr cert, uint id, [Out] byte[] data, ref uint size);
    public static string SignatureHash(X509Certificate2 cert) {
        uint size = 0;
        if (!CertGetCertificateContextProperty(cert.Handle, 15, null, ref size))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        byte[] bytes = new byte[size];
        if (!CertGetCertificateContextProperty(cert.Handle, 15, bytes, ref size))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        GC.KeepAlive(cert);
        return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
    }
}
'@

# FileVersionInfo uses zero for both a missing fixed block and a literal
# 0.0.0.0. Ask version.dll for the root when both quads are ambiguous.
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class CorpusVersion {
    [DllImport("version.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    static extern uint GetFileVersionInfoSizeW(string path, out uint ignored);
    [DllImport("version.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    static extern bool GetFileVersionInfoW(string path, uint ignored, uint length, IntPtr data);
    [DllImport("version.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern bool VerQueryValueW(IntPtr data, string key, out IntPtr value, out uint length);

    public static bool HasFixedInfo(string path) {
        uint ignored;
        uint size = GetFileVersionInfoSizeW(path, out ignored);
        if (size == 0) {
            int error = Marshal.GetLastWin32Error();
            // ERROR_RESOURCE_{DATA,TYPE,NAME,LANG}_NOT_FOUND.
            if (error == 0 || (error >= 1812 && error <= 1815)) return false;
            throw new Win32Exception(error);
        }
        IntPtr data = Marshal.AllocHGlobal(checked((int)size));
        try {
            if (!GetFileVersionInfoW(path, 0, size, data))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            IntPtr block;
            uint length;
            return VerQueryValueW(data, @"\", out block, out length) && length >= 52
                && block != IntPtr.Zero && Marshal.ReadInt32(block) == unchecked((int)0xFEEF04BD);
        } finally { Marshal.FreeHGlobal(data); }
    }
}
'@

function SignTool {
    $arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
    $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    Get-ChildItem -Path $kits -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^10\.' } | Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object { Join-Path $_.FullName "$arch\signtool.exe" } | Where-Object { Test-Path $_ } |
        Select-Object -First 1
}

function Invoke-Com($obj, [string]$name, [string]$kind, $argv) {
    $obj.GetType().InvokeMember($name, $kind, $null, $obj, $argv)
}

# The identity properties of a Windows Installer package.
function MsiProperties([string]$path) {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = $null; $view = $null; $info = $null
    try {
        $db = Invoke-Com $installer 'OpenDatabase' 'InvokeMethod' @($path, 0)
        $view = Invoke-Com $db 'OpenView' 'InvokeMethod' @('SELECT `Property`, `Value` FROM `Property`')
        Invoke-Com $view 'Execute' 'InvokeMethod' $null | Out-Null
        $props = [ordered]@{ ProductCode = $null; UpgradeCode = $null; ProductVersion = $null; Manufacturer = $null; ProductName = $null }
        while ($true) {
            $rec = Invoke-Com $view 'Fetch' 'InvokeMethod' $null
            if ($null -eq $rec) { break }
            $key = Invoke-Com $rec 'StringData' 'GetProperty' @(1)
            if ($props.Contains($key)) { $props[$key] = Invoke-Com $rec 'StringData' 'GetProperty' @(2) }
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($rec)
        }
        $info = Invoke-Com $db 'SummaryInformation' 'GetProperty' @(0)
        $props.PackageCode = Invoke-Com $info 'Property' 'GetProperty' @(9)
        $props
    } finally {
        if ($view) { Invoke-Com $view 'Close' 'InvokeMethod' $null | Out-Null; [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($view) }
        if ($info) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($info) }
        if ($db) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($db) }
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($installer)
    }
}

function IsPe([string]$path) {
    $fs = [System.IO.File]::OpenRead($path)
    try {
        $b = New-Object byte[] 2
        ($fs.Read($b, 0, 2) -eq 2) -and $b[0] -eq 0x4d -and $b[1] -eq 0x5a
    } finally { $fs.Dispose() }
}

$paths = @(Get-Content -LiteralPath $List -Encoding UTF8 | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$signtool = SignTool
$culture = (Get-UICulture).Name

# The code integrity policy cmdlets' hashes, keyed by list index.
$ciDir = Join-Path $Work ('ci-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $ciDir | Out-Null
$isPe = @{}
$indexBySha256 = @{}
for ($i = 0; $i -lt $paths.Count; $i++) {
    try {
        if (IsPe $paths[$i]) {
            $isPe[$i] = $true
            $ext = [System.IO.Path]::GetExtension($paths[$i])
            $copy = Join-Path $ciDir ("palisade-corpus-{0:d5}{1}" -f $i, $ext)
            Copy-Item -LiteralPath $paths[$i] -Destination $copy
            # New-CIPolicy emits a single rule for byte-identical copies. Map
            # the scanned bytes back to every original with that flat digest.
            $digest = (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($indexBySha256.ContainsKey($digest)) {
                Remove-Item -LiteralPath $copy
            } else {
                $indexBySha256[$digest] = $i
            }
        }
    } catch { Write-Warning ("cannot copy {0}: {1}" -f $paths[$i], $_.Exception.Message) }
}
$ci = @{}
$ciError = $null
if (Get-Command New-CIPolicy -ErrorAction SilentlyContinue) {
    $policy = Join-Path $Work 'ci-policy.xml'
    try {
        New-CIPolicy -Level Hash -ScanPath $ciDir -UserPEs -NoShadowCopy -FilePath $policy | Out-Null
        [xml]$xml = Get-Content -LiteralPath $policy -Raw
        foreach ($rule in $xml.SelectNodes("//*[local-name()='FileRules']/*[@Hash]")) {
            $friendly = $rule.GetAttribute('FriendlyName')
            if ($friendly -notmatch 'palisade-corpus-(\d{5})') { continue }
            $i = [int]$Matches[1]
            $kind = switch -Regex ($friendly) {
                ' Hash Page Sha256$' { 'page_sha256'; break }
                ' Hash Page Sha1$' { 'page_sha1'; break }
                ' Hash Sha256$' { 'auth_sha256'; break }
                ' Hash Sha1$' { 'auth_sha1'; break }
                default { $null }
            }
            if (-not $kind) { continue }
            if (-not $ci.ContainsKey($i)) { $ci[$i] = [ordered]@{ auth_sha256 = $null; auth_sha1 = $null; page_sha256 = $null; page_sha1 = $null } }
            $ci[$i][$kind] = $rule.GetAttribute('Hash').ToLowerInvariant()
        }
    } catch { $ciError = $_.Exception.Message; Write-Warning "the code integrity policy cmdlets failed: $ciError" }
} else {
    $ciError = 'the code integrity policy cmdlets are not installed'
}

$lines = New-Object System.Collections.Generic.List[string]
for ($i = 0; $i -lt $paths.Count; $i++) {
    $p = $paths[$i]
    $o = [ordered]@{ path = $p }
    try {
        $o.sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
        $o.is_pe = $isPe.ContainsKey($i)
        $o.sha1 = (Get-FileHash -LiteralPath $p -Algorithm SHA1).Hash.ToLowerInvariant()
        foreach ($alg in 'MD5', 'SHA384', 'SHA512') {
            $o[$alg.ToLowerInvariant()] = (Get-FileHash -LiteralPath $p -Algorithm $alg).Hash.ToLowerInvariant()
        }
        $sig = Get-AuthenticodeSignature -LiteralPath $p
        $o.sig_status = [string]$sig.Status
        $o.sig_type = [string]$sig.SignatureType
        $o.signer_thumb = if ($sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint.ToLowerInvariant() } else { $null }
        if ($sig.SignerCertificate) { $o.signer_tbs = [CorpusCertificate]::SignatureHash($sig.SignerCertificate) }
        if ($p -match '\.appx$') {
            $o.pfn = PackageFamily $p
            $o.package_verified = ([PalisadePackageId]::Verify($p) -eq 0)
        }
        $v = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($p)
        $o.file_ver = '{0}.{1}.{2}.{3}' -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart
        $o.prod_ver = '{0}.{1}.{2}.{3}' -f $v.ProductMajorPart, $v.ProductMinorPart, $v.ProductBuildPart, $v.ProductPrivatePart
        $o.has_fixed_version = $o.file_ver -ne '0.0.0.0' -or $o.prod_ver -ne '0.0.0.0' -or
            ($isPe.ContainsKey($i) -and [CorpusVersion]::HasFixedInfo($p))
        $o.original = $v.OriginalFilename
        $o.company = $v.CompanyName
        $o.product = $v.ProductName
        $o.description = $v.FileDescription
        $o.internal = $v.InternalName
        $dir = Split-Path -Parent $p
        $leaf = Split-Path -Leaf $p
        $o.has_mui = (Test-Path -LiteralPath (Join-Path $dir "$culture\$leaf.mui")) -or (Test-Path -LiteralPath (Join-Path $dir "en-US\$leaf.mui"))
        if ($o.has_mui -and $o.is_pe) {
            # The policy scan already staged these exact bytes in a directory
            # without satellites. Ask FileVersionInfo on that copy too.
            $index = $indexBySha256[$o.sha256]
            $original = $paths[$index]
            $copy = Join-Path $ciDir ("palisade-corpus-{0:d5}{1}" -f $index, [System.IO.Path]::GetExtension($original))
            $base = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($copy)
            $o.base_version = [ordered]@{ original = $base.OriginalFilename; company = $base.CompanyName; product = $base.ProductName; description = $base.FileDescription; internal = $base.InternalName }
        }
        $o.signtool = $null
        if ($signtool) {
            # Windows PowerShell 5.1 turns redirected native stderr (`*>`) into
            # a terminating error when $ErrorActionPreference is 'Stop'. Lower
            # it around signtool so a failed signature check records the exit
            # code instead of aborting the file's OS reference record.
            $prevPref = $ErrorActionPreference
            $ErrorActionPreference = 'SilentlyContinue'
            try {
                & $signtool verify /pa /a /all /q $p *> $null
                $o.signtool = $LASTEXITCODE
            } finally {
                $ErrorActionPreference = $prevPref
            }
        }
        $o.msi = $null
        if ($p -match '\.msi$') {
            try { $o.msi = MsiProperties $p } catch { $o.msi_error = $_.Exception.Message }
        }
        $o.ci = $null
        if ($isPe.ContainsKey($i) -and -not $ciError) {
            $o.ci = if ($indexBySha256.ContainsKey($o.sha256) -and $ci.ContainsKey($indexBySha256[$o.sha256])) {
                $ci[$indexBySha256[$o.sha256]]
            } else { [ordered]@{ auth_sha256 = $null; auth_sha1 = $null; page_sha256 = $null; page_sha1 = $null } }
        }
    } catch {
        $o.error = $_.Exception.Message
    }
    $lines.Add(($o | ConvertTo-Json -Compress -Depth 4))
}
# Discard only this scan's copies. The XML keeps the native rule set.
Remove-Item -LiteralPath $ciDir -Recurse -Force
$meta = [ordered]@{
    meta = $true
    os_version = [System.Environment]::OSVersion.Version.ToString()
    # 1 workstation, 2 domain controller, 3 server. (The caption names the
    # vendor, which the summary fixture must not.)
    os_product_type = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue | ForEach-Object { $_.ProductType })
    arch = $env:PROCESSOR_ARCHITECTURE
    signtool = [bool]$signtool
    ci_error = $ciError
}
$lines.Add(($meta | ConvertTo-Json -Compress))
[System.IO.File]::WriteAllLines($Out, $lines, $utf8)
