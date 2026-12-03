#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Silent Windows MSI deployment wrapper for the Palisade agent.
.DESCRIPTION
    Installs Palisade silently with default logging to %WINDIR%\Temp\PalisadeAgentInstall.log,
    maps exit codes 0 and 3010 cleanly, and optionally delivers an enrolment token via the
    SYSTEM/Administrators-protected handoff file instead of passing it on the msiexec command line.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$MsiPath,

    [string]$ServerUrl,
    [string]$GroupKey,
    [string]$EnrollToken,
    [switch]$UseTokenHandoffFile,
    [string]$ConfigFile,
    [string]$PolicyBundle,
    [ValidateSet('', 'audit', 'monitor', 'learning', 'enforce', 'disabled')]
    [string]$Mode = '',
    [ValidateSet('', 'audit', 'inherit')]
    [string]$InitialMode = '',
    [ValidateSet('', 'full', 'standard', 'minimal')]
    [string]$TelemetryLevel = '',
    [ValidateSet('', 'error', 'warn', 'info', 'debug', 'trace')]
    [string]$LogLevel = '',
    [string]$Proxy,
    [string]$ProxyUser,
    [string]$ProxyPass,
    [string]$Tags,
    [string]$Relays,
    [string]$InstallDir,
    [switch]$AllowCustomDir,
    [switch]$SkipEnroll,
    [switch]$GoldenImage,
    [switch]$NoTray,
    [switch]$AddToPath,
    [string]$UnlockToken,
    [switch]$AllowDowngrade,
    [string]$LogPath = (Join-Path $env:WINDIR 'Temp\PalisadeAgentInstall.log')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($InstallDir -and -not $AllowCustomDir) {
    throw 'InstallDir requires -AllowCustomDir.'
}
if (($ProxyUser -and -not $ProxyPass) -or ($ProxyPass -and -not $ProxyUser)) {
    throw 'ProxyUser and ProxyPass must be provided together.'
}

$logDir = Split-Path -Parent $LogPath
if ($logDir -and -not (Test-Path -LiteralPath $logDir)) {
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
}

function Format-MsiArg {
    param([string]$Name, [string]$Value)
    $escaped = $Value.Replace('"', '""')
    return "$Name=`"$escaped`""
}

$argsList = @(
    '/i', "`"$((Resolve-Path -LiteralPath $MsiPath).Path)`"",
    '/qn',
    '/norestart',
    '/l*v', "`"$LogPath`""
)

if ($ServerUrl)      { $argsList += Format-MsiArg 'SERVER_URL' $ServerUrl }
if ($GroupKey)       { $argsList += Format-MsiArg 'GROUP_KEY' $GroupKey }
if ($EnrollToken -and -not $UseTokenHandoffFile) {
    $argsList += Format-MsiArg 'ENROLL_TOKEN' $EnrollToken
}
if ($ConfigFile)     { $argsList += Format-MsiArg 'CONFIGFILE' $ConfigFile }
if ($PolicyBundle)   { $argsList += Format-MsiArg 'POLICY_BUNDLE' $PolicyBundle }
if ($Mode)           { $argsList += Format-MsiArg 'MODE' $Mode }
if ($InitialMode)    { $argsList += Format-MsiArg 'INITIALMODE' $InitialMode }
if ($TelemetryLevel) { $argsList += Format-MsiArg 'TELEMETRYLEVEL' $TelemetryLevel }
if ($LogLevel)       { $argsList += Format-MsiArg 'LOGLEVEL' $LogLevel }
if ($Proxy)          { $argsList += Format-MsiArg 'PROXY' $Proxy }
if ($ProxyUser)      { $argsList += Format-MsiArg 'PROXYUSER' $ProxyUser }
if ($ProxyPass)      { $argsList += Format-MsiArg 'PROXYPASS' $ProxyPass }
if ($Tags)           { $argsList += Format-MsiArg 'TAGS' $Tags }
if ($Relays)         { $argsList += Format-MsiArg 'RELAYS' $Relays }
if ($AllowCustomDir) { $argsList += 'ALLOWCUSTOMDIR=1' }
if ($InstallDir)     { $argsList += Format-MsiArg 'INSTALLDIR' $InstallDir }
if ($SkipEnroll)     { $argsList += 'SKIP_ENROLL=1' }
if ($GoldenImage)    { $argsList += 'GOLDENIMAGE=1' }
if ($NoTray)         { $argsList += 'NO_TRAY=1' }
if ($AddToPath)      { $argsList += 'ADD_TO_PATH=1' }
if ($UnlockToken)    { $argsList += Format-MsiArg 'UNLOCK_TOKEN' $UnlockToken }
if ($AllowDowngrade) { $argsList += 'ALLOWDOWNGRADE=1' }

$proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $argsList -Wait -PassThru -NoNewWindow
$code = $proc.ExitCode

if ($code -ne 0 -and $code -ne 3010) {
    Write-Error "Palisade MSI installation failed with exit code $code. Inspect $LogPath."
    exit $code
}

if ($EnrollToken -and $UseTokenHandoffFile -and -not $GoldenImage -and -not $SkipEnroll) {
    $handoff = Join-Path $env:ProgramData 'Palisade\enroll.token'
    Set-Content -LiteralPath $handoff -Value $EnrollToken -NoNewline -Encoding Ascii
    Restart-Service -Name 'PalisadeAgent' -Force
}

Write-Output "Palisade MSI installation completed with exit code $code (log: $LogPath)."
exit $code
