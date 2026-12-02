#Requires -Version 5.1
<#
.SYNOPSIS
    Generates a Windows Installer transform (.mst) for Group Policy Software Installation.
.DESCRIPTION
    Clones the base Palisade MSI into a temporary database, applies non-secret Property table
    overrides, and generates an .mst transform using the native WindowsInstaller.Installer COM
    object. Refuses secret properties (ENROLL_TOKEN, PROXYUSER, PROXYPASS, UNLOCK_TOKEN,
    ALLOW_UNINSTALL) so credentials are never persisted in a readable SYSVOL share.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$BaseMsi,

    [Parameter(Mandatory = $true)]
    [string]$OutputMst,

    [Parameter(Mandatory = $true)]
    [hashtable]$Properties
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$forbidden = @('ENROLL_TOKEN', 'PROXYUSER', 'PROXYPASS', 'UNLOCK_TOKEN', 'ALLOW_UNINSTALL')
foreach ($key in $Properties.Keys) {
    $upper = $key.ToString().ToUpperInvariant()
    if ($forbidden -contains $upper) {
        throw "Refusing to embed secret property '$upper' in a GPO transform (.mst). Deliver secrets via DPAPI handoff file or signed CONFIGFILE instead."
    }
}

$baseFull = (Resolve-Path -LiteralPath $BaseMsi).Path
$outFull = [System.IO.Path]::GetFullPath($OutputMst)
$tempMsi = Join-Path ([System.IO.Path]::GetTempPath()) ("palisade-mst-" + [System.Guid]::NewGuid().ToString('N') + '.msi')

Copy-Item -LiteralPath $baseFull -Destination $tempMsi -Force

$installer = New-Object -ComObject WindowsInstaller.Installer
$baseDb = $null
$modDb = $null

try {
    # 0 = msiOpenDatabaseModeReadOnly, 1 = msiOpenDatabaseModeTransact
    $baseDb = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($baseFull, 0))
    $modDb = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($tempMsi, 1))

    foreach ($entry in $Properties.GetEnumerator()) {
        $propName = $entry.Key.ToString()
        $propValue = $entry.Value.ToString()

        $selectView = $modDb.GetType().InvokeMember(
            'OpenView', 'InvokeMethod', $null, $modDb,
            @("SELECT ``Property``, ``Value`` FROM ``Property`` WHERE ``Property`` = '$propName'")
        )
        $selectView.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $selectView, $null) | Out-Null
        $existing = $selectView.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $selectView, $null)
        $selectView.GetType().InvokeMember('Close', 'InvokeMethod', $null, $selectView, $null) | Out-Null

        if ($null -ne $existing) {
            $updateView = $modDb.GetType().InvokeMember(
                'OpenView', 'InvokeMethod', $null, $modDb,
                @("UPDATE ``Property`` SET ``Value`` = ? WHERE ``Property`` = ?")
            )
            $rec = $installer.GetType().InvokeMember('CreateRecord', 'InvokeMethod', $null, $installer, @(2))
            $rec.GetType().InvokeMember('StringData', 'SetProperty', $null, $rec, @(1, $propValue))
            $rec.GetType().InvokeMember('StringData', 'SetProperty', $null, $rec, @(2, $propName))
            $updateView.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $updateView, @($rec)) | Out-Null
            $updateView.GetType().InvokeMember('Close', 'InvokeMethod', $null, $updateView, $null) | Out-Null
        } else {
            $insertView = $modDb.GetType().InvokeMember(
                'OpenView', 'InvokeMethod', $null, $modDb,
                @("INSERT INTO ``Property`` (``Property``, ``Value``) VALUES (?, ?)")
            )
            $rec = $installer.GetType().InvokeMember('CreateRecord', 'InvokeMethod', $null, $installer, @(2))
            $rec.GetType().InvokeMember('StringData', 'SetProperty', $null, $rec, @(1, $propName))
            $rec.GetType().InvokeMember('StringData', 'SetProperty', $null, $rec, @(2, $propValue))
            $insertView.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $insertView, @($rec)) | Out-Null
            $insertView.GetType().InvokeMember('Close', 'InvokeMethod', $null, $insertView, $null) | Out-Null
        }
    }

    $modDb.GetType().InvokeMember('Commit', 'InvokeMethod', $null, $modDb, $null) | Out-Null
    $changed = $modDb.GetType().InvokeMember('GenerateTransform', 'InvokeMethod', $null, $modDb, @($baseDb, $outFull))
    if (-not $changed) {
        throw 'No differences detected; transform was not written.'
    }
    # Error conditions: 0; Validation flags: 0x0922 (language + product + version match)
    $modDb.GetType().InvokeMember('CreateTransformSummaryInfo', 'InvokeMethod', $null, $modDb, @($baseDb, $outFull, 0, 0x0922)) | Out-Null
    Write-Output "Generated GPO transform: $outFull"
} finally {
    if ($modDb)  { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($modDb) }
    if ($baseDb) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($baseDb) }
    if ($installer) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($installer) }
    if (Test-Path -LiteralPath $tempMsi) {
        Remove-Item -LiteralPath $tempMsi -Force -ErrorAction SilentlyContinue
    }
}
