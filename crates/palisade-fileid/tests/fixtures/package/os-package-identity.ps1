# Asks the OS about app packages (#53), for tests/package_os.rs.
#
# For each publisher string in -Publishers (one per line), the OS package
# identity API (Windows.ApplicationModel package family name derivation,
# via the PackageFamilyNameFromId function) computes the family name of a
# package called Palisade.Probe from that publisher. For each package in
# -Dir, the OS trust-verification API (WinVerifyTrust, the generic
# verify action, no revocation check, no UI) reports its result code.
# Output, tab-separated:
#   PFN <tab> publisher <tab> family name
#   FULL <tab> x64|bundle <tab> full name (of the first publisher)
#   SIG <tab> file name <tab> result code (hex)
#   DIAG <tab> file name <tab> route=result
#
# DIAG lines ask the OS about each package by other routes, so that one
# run shows why a package is or is not recognised:
#   handle    WinVerifyTrust as for SIG, with an open file handle too
#   subject   the subject type the OS signature layer assigns the file
#             (CryptSIPRetrieveSubjectGuid): the package or bundle GUID
#             when the OS takes it for one
#   reader    the OS packaging API's package or bundle reader
#             (CreatePackageReader / CreateBundleReader), which validates
#             the container, the manifest and the block map
#   readerlog what that API wrote to its operational event log meanwhile
#             (why it refused the package)
#   cmdlet    Get-AuthenticodeSignature's status and message
#
# Exit codes: 0 done, 3 a needed OS component is not available.
param(
    [Parameter(Mandatory = $true)][string]$Publishers,
    [Parameter(Mandatory = $true)][string]$Dir,
    [Parameter(Mandatory = $true)][string]$Out
)
$ErrorActionPreference = 'Stop'
try {
    Add-Type -Path (Join-Path $PSScriptRoot 'PalisadePackageId.cs')
} catch {
    Write-Output "the package identity API is not available: $_"
    exit 3
}
$lines = New-Object System.Collections.Generic.List[string]
foreach ($p in Get-Content -LiteralPath $Publishers -Encoding UTF8) {
    if ($p.Length -eq 0) { continue }
    $lines.Add(("PFN`t{0}`t{1}" -f $p, [PalisadePackageId]::Family('Palisade.Probe', $p)))
}
# Full names: x64 (9) with no resource ID, and neutral with the bundle's `~`,
# of the first publisher (if any were given).
$first = @(Get-Content -LiteralPath $Publishers -Encoding UTF8 | Where-Object { $_ }) | Select-Object -First 1
if ($first) {
    $lines.Add("FULL`tx64`t{0}" -f [PalisadePackageId]::Full('Palisade.Probe', $first, 9, $null))
    $lines.Add("FULL`tbundle`t{0}" -f [PalisadePackageId]::Full('Palisade.Probe', $first, 11, '~'))
}
foreach ($file in Get-ChildItem -LiteralPath $Dir -File) {
    if ($file.Extension -notin '.msix', '.msixbundle') { continue }
    $rc = [PalisadePackageId]::Verify($file.FullName)
    $lines.Add(("SIG`t{0}`t{1:x8}" -f $file.Name, $rc))
    # Diagnostics. Each route is asked on its own, so one that fails does
    # not hide the others.
    $diag = [ordered]@{}
    try { $diag.handle = '{0:x8}' -f [PalisadePackageId]::VerifyHandle($file.FullName) } catch { $diag.handle = "error $_" }
    try { $diag.subject = [PalisadePackageId]::Subject($file.FullName) } catch { $diag.subject = "error $_" }
    $since = Get-Date
    try { $diag.reader = [PalisadePackageId]::Reader($file.FullName, $file.Extension -eq '.msixbundle') } catch { $diag.reader = "error $_" }
    # The packaging API logs why it refused a package (the manifest line
    # and rule, for example) to its operational event log.
    try {
        # The log is found by its name's ending, which avoids spelling out
        # the vendor prefix it carries.
        $log = (Get-WinEvent -ListLog '*-Windows-AppxPackaging/Operational' -ErrorAction Stop | Select-Object -First 1).LogName
        $events = Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $since.AddSeconds(-1) } -MaxEvents 4 -ErrorAction Stop
        $diag.readerlog = ($events | ForEach-Object { "[$($_.Id)] $($_.Message)" }) -join ' | '
    } catch { $diag.readerlog = "none ($($_.Exception.Message))" }
    try {
        $a = Get-AuthenticodeSignature -LiteralPath $file.FullName
        $diag.cmdlet = "$($a.Status) $($a.StatusMessage)"
    } catch { $diag.cmdlet = "error $_" }
    foreach ($k in $diag.Keys) {
        $v = ([string]$diag[$k]) -replace '\s+', ' '
        $lines.Add(("DIAG`t{0}`t{1}={2}" -f $file.Name, $k, $v))
    }
}
Set-Content -LiteralPath $Out -Value $lines -Encoding UTF8
