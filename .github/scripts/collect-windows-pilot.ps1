# Read-only software inventory for disposable hosted Windows runners (Palisade #78).
# Licensed under MIT. Uses Windows PowerShell 5.1, no external modules.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_./-]{1,160}$')][string]$DeviceId,
    [Parameter(Mandatory)][string]$OutputFile,
    [string]$Pal,
    [string]$AnchorDir
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Run on Windows.' }
if ($Pal -and (-not (Test-Path -LiteralPath $Pal -PathType Leaf) -or -not (Test-Path -LiteralPath $AnchorDir -PathType Container))) {
    throw 'Supply the built pal.exe and the prepared native corpus anchor directory together.'
}

$rows = [System.Collections.Generic.List[object]]::new()
$paths = @{}
$fileFacts = @{}
$failures = [System.Collections.Generic.List[string]]::new()
$utf8 = [Text.UTF8Encoding]::new($false)

function Digest([string]$value) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($value)))).Replace('-','').ToLowerInvariant() }
    finally { $hash.Dispose() }
}
function Label($value) {
    if ($null -eq $value) { return $null }
    $s = ([string]$value).Trim()
    if (!$s -or $s.Length -gt 300 -or $s -match '[\x00-\x1f\x7f]|[A-Za-z]:[\\/]|\\\\|[\w.+-]+@[\w.-]+') { return $null }
    $s
}
function GuidLabel($value) {
    $id = [Guid]::Empty
    if ([Guid]::TryParse([string]$value,[ref]$id)) { return $id.ToString('B').ToUpperInvariant() }
    return $null
}
function Add-File($row, [string]$path, [string]$relation) {
    if (!$path -or $path -notmatch '^[a-z]:\\' -or $path -match '\x00|(?:^|\\)\.\.(?:\\|$)' -or $path -notmatch '\.(exe|msi)$') { return }
    try {
        $item = Get-Item -LiteralPath $path -ErrorAction Stop
        if ($item -isnot [IO.FileInfo] -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
        if (!$paths.ContainsKey($item.FullName)) { $paths[$item.FullName] = [System.Collections.Generic.List[object]]::new() }
        $paths[$item.FullName].Add(@{row=$row;relation=$relation})
    } catch { return }
}
function Com($obj,[string]$method,[string]$kind,$arguments) {
    $obj.GetType().InvokeMember($method,$kind,$null,$obj,$arguments)
}

function MsiIdentity($installer, [string]$path) {
    $db = $null; $view = $null; $record = $null
    $result = [ordered]@{ProductCode=$null;UpgradeCode=$null;ProductName=$null;ProductVersion=$null;Manufacturer=$null}
    try {
        $db = Com $installer 'OpenDatabase' 'InvokeMethod' @($path,0)
        $view = Com $db 'OpenView' 'InvokeMethod' @('SELECT `Property`, `Value` FROM `Property`')
        Com $view 'Execute' 'InvokeMethod' $null | Out-Null
        while ($true) {
            $record = Com $view 'Fetch' 'InvokeMethod' $null
            if (!$record) { break }
            try {
                $name = Com $record 'StringData' 'GetProperty' @(1)
                if ($result.Contains($name)) {
                    $value = Com $record 'StringData' 'GetProperty' @(2)
                    $result[$name] = if ($name -in @('ProductCode','UpgradeCode')) { GuidLabel $value } else { Label $value }
                }
            } finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($record) }
        }
        $result
    } finally {
        if ($view) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($view) }
        if ($db) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($db) }
    }
}

# Windows Installer automation only reads the machine's existing registration and cached package.
# Querying Win32_Product can trigger repair and is intentionally avoided.
$installer = New-Object -ComObject WindowsInstaller.Installer
$registryRows = @{}
$uninstall = 'Software\Microsoft\Windows\CurrentVersion\Uninstall'
foreach ($scope in 'LocalMachine','CurrentUser') {
    foreach ($view in 'Registry64','Registry32') {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]$scope,[Microsoft.Win32.RegistryView]$view)
        try {
            $root = $base.OpenSubKey($uninstall)
            if (!$root) { continue }
            try {
                foreach ($name in $root.GetSubKeyNames()) {
                    $key = $root.OpenSubKey($name)
                    if (!$key) { throw "Registration disappeared during collection ($scope/$view)." }
                    try {
                        $display = Label $key.GetValue('DisplayName')
                        $version = Label $key.GetValue('DisplayVersion')
                        $publisher = Label $key.GetValue('Publisher')
                        $product = GuidLabel $name
                        $keyHash = Digest ($scope + [char]31 + $name.ToLowerInvariant())
                        $id = 'arp:' + (Digest ($keyHash + [char]31 + $display + [char]31 + $version + [char]31 + $publisher))
                        if ($registryRows.ContainsKey($id)) {
                            $registryRows[$id].views.Add($view)
                            continue
                        }
                        $views = [System.Collections.Generic.List[string]]::new()
                        $views.Add($view)
                        $row = [ordered]@{type='observation';device=$DeviceId;installation=$id;source='uninstall_registry';scope=$scope;views=$views;registration_key_hash=$keyHash;display_name=$display;display_version=$version;declared_publisher=$publisher;product_code=$product;windows_installer=($key.GetValue('WindowsInstaller') -eq 1);system_component=($key.GetValue('SystemComponent') -eq 1);release_type=(Label $key.GetValue('ReleaseType'));has_parent=([bool]$key.GetValue('ParentKeyName'));winget_id=(Label $key.GetValue('WinGetPackageIdentifier'));files=[System.Collections.Generic.List[object]]::new()}
                        $registryRows[$id] = $row
                        $rows.Add($row)
                        if ($product -and $row.windows_installer) {
                            try {
                                $cache = Com $installer 'ProductInfo' 'GetProperty' @($product,'LocalPackage')
                                $cacheRoot = [IO.Path]::Combine($env:SystemRoot,'Installer') + '\'
                                if ($cache -and $cache.StartsWith($cacheRoot,[StringComparison]::OrdinalIgnoreCase)) { Add-File $row $cache 'registered_msi' }
                            } catch { $row.msi_cache_unavailable = $true }
                        }
                        # An icon is only a candidate executable. Never execute it, pass a
                        # command line to a shell, or assume its owner is the installed app.
                        $icon = [Environment]::ExpandEnvironmentVariables([string]$key.GetValue('DisplayIcon'))
                        if ($icon -match '^\s*"?([A-Za-z]:\\[^"]+?\.exe)"?(?:\s*,\s*-?\d+)?\s*$') { Add-File $row $Matches[1] 'display_icon' }
                    } finally { $key.Dispose() }
                }
            } finally { $root.Dispose() }
        } finally { $base.Dispose() }
    }
}
# Keep each registered main/framework package and its version. A staged-only
# package and a second user on the same device do not create extra installations.
$packages = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main,Framework -ErrorAction Stop)
foreach ($pkg in $packages) {
    $users = @($pkg.PackageUserInformation | Where-Object { [string]$_.InstallState -eq 'Installed' })
    if ($users.Count -eq 0) { continue }
    $full = Label $pkg.PackageFullName
    if (!$full) { throw 'A package registration has no usable full name.' }
    $row = [ordered]@{type='observation';device=$DeviceId;installation=('appx:' + $full);source='appx_registration';display_name=(Label $pkg.Name);display_version=([string]$pkg.Version);package_full_name=$full;pfn=(Label $pkg.PackageFamilyName);manifest_publisher=(Label $pkg.Publisher);publisher_id=(Label $pkg.PublisherId);architecture=([string]$pkg.Architecture);signature_kind=([string]$pkg.SignatureKind);status=([string]$pkg.Status);is_framework=([bool]$pkg.IsFramework);development_mode=([bool]$pkg.IsDevelopmentMode);files=[System.Collections.Generic.List[object]]::new()}
    $rows.Add($row)
    try {
        $manifest = Get-AppxPackageManifest -Package $pkg.PackageFullName -ErrorAction Stop
        $prefix = [IO.Path]::GetFullPath($pkg.InstallLocation).TrimEnd('\') + '\'
        foreach ($app in $manifest.SelectNodes("//*[local-name()='Applications']/*[local-name()='Application']")) {
            $rel = $app.GetAttribute('Executable')
            if (!$rel -or [IO.Path]::IsPathRooted($rel)) { continue }
            $path = [IO.Path]::GetFullPath([IO.Path]::Combine($prefix,$rel))
            if ($path.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) { Add-File $row $path 'registered_app_executable' }
        }
    } catch { $row.manifest_unavailable = $true }
}

$work = [IO.Path]::Combine([IO.Path]::GetTempPath(),'palisade-pilot-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($work)
try {
    foreach ($path in @($paths.Keys)) {
        try {
            $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
            $sig = Get-AuthenticodeSignature -LiteralPath $path
            $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
            $ref = [ordered]@{sha256=$hash;signature_status=([string]$sig.Status);signature_kind=([string]$sig.SignatureType);verified_signer=$null;leaf_thumbprint=$null;product_name=(Label $v.ProductName);file_version=(Label $v.FileVersion)}
            if ([string]$sig.Status -eq 'Valid' -and $sig.SignerCertificate) {
                $ref.verified_signer = Label $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)
                $ref.leaf_thumbprint = $sig.SignerCertificate.Thumbprint.ToLowerInvariant()
            }
            if ([IO.Path]::GetExtension($path) -eq '.msi') {
                try { $ref.msi = MsiIdentity $installer $path } catch { $ref.msi_unavailable = $true }
            }
            foreach ($link in $paths[$path]) { $link.row.files.Add(@{sha256=$hash;relation=$link.relation}) }
            $fileFacts[$path] = $ref
        } catch { $failures.Add('unreadable_candidate') }
    }

    if ($Pal -and $fileFacts.Count) {
        $list = Join-Path $work 'paths.txt'
        [IO.File]::WriteAllLines($list,[string[]]$fileFacts.Keys,$utf8)
        $errorLog = Join-Path $work 'inspect-errors.txt'
        & $Pal fileid inspect --json --tiers t0,t1,t2,t3,t5 --paths-from $list --anchor-dir $AnchorDir 2> $errorLog | ForEach-Object {
            $f = $_ | ConvertFrom-Json
            if ($f.schema -ne 'fileid.v1' -or !$fileFacts.ContainsKey([string]$f.path)) { throw 'Unexpected file identity record.' }
            $ref = $fileFacts[[string]$f.path]
            if ($f.hashes.value.sha256 -ne $ref.sha256) { throw 'Identity and native hash differ.' }
            # Content-only projection of genuine pal output. Never copy per-device
            # fields, raw signatures, arbitrary certificate extensions or error text.
            $identity = [ordered]@{schema='fileid.v1';content_sha256=$ref.sha256}
            if ($f.kind.status -eq 'computed') { $identity.kind = @{status='computed';value=@{content_kind=$f.kind.value.content_kind;pe_sub_kind=$f.kind.value.pe_sub_kind}} }
            if ($f.signing_state.status -eq 'computed') {
                $signer = $f.signing_state.value.signer
                $identity.signing_state = @{status='computed';value=@{state=$f.signing_state.value.state;signer=@{publisher_name=(Label $signer.publisher_name);product_name=(Label $signer.product_name);leaf=@{tbs_hash_sha256=$signer.leaf.tbs_hash_sha256}}}}
            }
            if ($f.pe.status -eq 'computed') {
                $v = $f.pe.value.version
                $identity.pe = @{status='computed';value=@{version=@{product_name=(Label $v.product_name);file_version_quad=$v.file_version_quad;product_version_quad=$v.product_version_quad}}}
            }
            if ($f.installer.status -eq 'computed') {
                $i = $f.installer.value
                $identity.installer = @{status='computed';value=@{signature_valid=$i.signature_valid;product_code=$i.product_code;upgrade_code=$i.upgrade_code;product_version=(Label $i.product_version);product_name=(Label $i.product_name)}}
            }
            if ($f.package.status -eq 'computed') {
                $identity.package = @{status='computed';value=@{signature_valid=$f.package.value.signature_valid;pfn=(Label $f.package.value.pfn);is_framework=$f.package.value.is_framework}}
            }
            $ref.fileid = $identity
        }
        if ($LASTEXITCODE -notin @(0,1) -or !@($fileFacts.Values | Where-Object { $_.fileid }).Count) { throw 'pal did not produce usable content records.' }
    }
    $writer = [IO.StreamWriter]::new($OutputFile,$false,$utf8)
    try {
        $meta = [ordered]@{type='metadata';schema='palisade.public-windows-inventory.v1';device=$DeviceId;image_os=(Label $env:ImageOS);image_version=(Label $env:ImageVersion);architecture=$env:PROCESSOR_ARCHITECTURE;observation_count=$rows.Count;registry_count=$registryRows.Count;candidate_paths=$paths.Count;unreadable_candidates=$failures.Count;pal_supplied=[bool]$Pal}
        $writer.WriteLine(($meta | ConvertTo-Json -Compress -Depth 12))
        foreach ($r in ($rows | Sort-Object { $_.installation })) { $writer.WriteLine(($r | ConvertTo-Json -Compress -Depth 12)) }
        foreach ($f in ($fileFacts.Values | Sort-Object { $_.sha256 } -Unique)) { $writer.WriteLine((@{type='file';device=$DeviceId;facts=$f} | ConvertTo-Json -Compress -Depth 12)) }
    } finally { $writer.Dispose() }
} finally {
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($installer)
    [IO.Directory]::Delete($work,$true)
}
