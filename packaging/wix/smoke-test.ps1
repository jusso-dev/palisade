<#
.SYNOPSIS
  Installs, upgrades, downgrades, repairs and removes the Palisade package
  on this machine, checking each step (#22). CI runs it on the hosted
  Windows runners; see docs/packaging.md.

.DESCRIPTION
  It installs a Windows service and writes to HKLM, so it needs an
  elevated shell, and it is meant for a throwaway machine. `cargo xtask ci`
  never runs it.

  -Current and -Next are `cargo xtask dist --msi` output folders, the second
  built with --bump-patch. -Arch is x64 or arm64.
#>
param(
  [Parameter(Mandatory)] [string] $Current,
  [Parameter(Mandatory)] [string] $Next,
  [Parameter(Mandatory)] [ValidateSet('x64', 'arm64')] [string] $Arch,
  [switch] $RequireServerCore2022,
  [switch] $ContainerLayer
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Service = 'PalisadeAgent'
$InstallDir = Join-Path $env:ProgramFiles 'Palisade'
$DataDir = Join-Path $env:ProgramData 'Palisade'
$SettingsKey = 'HKLM:\SOFTWARE\Palisade\Agent'
$Logs = Join-Path ([IO.Path]::GetTempPath()) 'palisade-smoke'
New-Item -ItemType Directory -Force $Logs | Out-Null
# A value that must never reach a log. Random per run, so a match cannot
# be a coincidence from an earlier run.
$Canary = 'canary-' + [guid]::NewGuid().ToString('N')
$script:Failures = 0

function Check([bool] $Ok, [string] $What) {
  if ($Ok) {
    Write-Host "ok:   $What"
  } else {
    Write-Host "::error title=Package smoke test::$What"
    $script:Failures++
  }
}

function Package([string] $Dir) {
  $found = @(Get-ChildItem -Path $Dir -Filter "Palisade-*-$Arch.msi")
  if ($found.Count -ne 1) { throw "expected one Palisade-*-$Arch.msi in $Dir, found $($found.Count)" }
  $found[0].FullName
}

function Msiexec([string] $Name, [string[]] $Arguments) {
  $log = Join-Path $Logs "$Name.log"
  $all = $Arguments + @('/qn', '/norestart', '/l*vx', "`"$log`"")
  $p = Start-Process -FilePath msiexec.exe -ArgumentList $all -Wait -PassThru
  Write-Host "msiexec $Name -> $($p.ExitCode)"
  [pscustomobject]@{ Code = $p.ExitCode; Log = $log }
}

# Prints the part of a log around the first failed action, with the
# canary redacted, so a failure in CI can be diagnosed from the job log.
function ShowFailure([string] $Log) {
  $lines = @(Get-Content -Path $Log)
  $at = 0
  for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match 'Return value 3') { $at = $i; break }
  }
  $from = [Math]::Max(0, $at - 60)
  $to = [Math]::Min($lines.Count - 1, $at + 5)
  Write-Host "--- $Log, lines $from to $to ---"
  foreach ($line in $lines[$from..$to]) { Write-Host ($line.Replace($Canary, '<canary>')) }
  Write-Host '--- end ---'
}

# Stops the run: later checks depend on this one.
function Require([bool] $Ok, [string] $What, $Result) {
  Check $Ok $What
  if (-not $Ok) {
    if ($null -ne $Result) { ShowFailure $Result.Log }
    Write-Host "$($script:Failures) check(s) failed. Logs: $Logs"
    exit 1
  }
}

# Reads the first column of a query on a package, through the Windows
# Installer API. A table the package does not have has no rows.
function MsiQuery([string] $Msi, [string] $Sql) {
  $installer = New-Object -ComObject WindowsInstaller.Installer
  $db = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($Msi, 0))
  if ($Sql -match 'FROM `(\w+)`') {
    $state = $db.GetType().InvokeMember('TablePersistent', 'GetProperty', $null, $db, @($Matches[1]))
    # 1 = the table exists (MSICONDITION_TRUE).
    if ($state -ne 1) {
      [Runtime.InteropServices.Marshal]::ReleaseComObject($db) | Out-Null
      return , @()
    }
  }
  $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @($Sql))
  $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null) | Out-Null
  $rows = @()
  while ($true) {
    $record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
    if ($null -eq $record) { break }
    $rows += $record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, 1)
  }
  $view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) | Out-Null
  [Runtime.InteropServices.Marshal]::ReleaseComObject($db) | Out-Null
  , $rows
}

function MsiProperty([string] $Msi, [string] $Name) {
  $rows = MsiQuery $Msi "SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = '$Name'"
  if ($rows.Count -eq 0) { $null } else { $rows[0] }
}

function Installed([string] $UpgradeCode) {
  # Products registered under this upgrade code, as product codes. Always
  # an array, even when empty.
  $installer = New-Object -ComObject WindowsInstaller.Installer
  $list = $installer.GetType().InvokeMember('RelatedProducts', 'GetProperty', $null, $installer, @($UpgradeCode))
  $codes = @()
  foreach ($code in $list) { $codes += [string]$code }
  , $codes
}

# A registry value, or $null when it or its key does not exist.
function RegValue([string] $Key, [string] $Name) {
  $item = Get-Item -Path $Key -ErrorAction SilentlyContinue
  if ($null -eq $item) { return $null }
  $item.GetValue($Name, $null)
}

function Setting([string] $Name) { RegValue $SettingsKey $Name }

# The sign-in (Run) key, read from the package's Registry table, so the
# OS-defined path is written in one place only (xtask/src/dist/os_ids.rs).
$script:RunKey = $null
function RunValue { RegValue "HKLM:\$script:RunKey" 'Palisade' }
# Server Core has no desktop shell: the package never starts the notifier
# there (#68). The hosted runners have a desktop, so this is the usual
# path; the Server Core container takes the other.
$script:ServerCore = $false
function NotifierExpected { -not $script:ServerCore }

function MachinePath { [Environment]::GetEnvironmentVariable('Path', 'Machine') }

function PeMachine([string] $File) {
  $bytes = [IO.File]::ReadAllBytes($File)
  $pe = [BitConverter]::ToInt32($bytes, 0x3c)
  [BitConverter]::ToUInt16($bytes, $pe + 4)
}

function NoCanary([string] $Log, [string] $What) {
  $text = Get-Content -Raw -Path $Log
  Check (-not $text.Contains($Canary)) "$What`: the enrolment token is not in the verbose log"
}

$CurrentMsi = Package $Current
$NextMsi = Package $Next
$UpgradeCode = MsiProperty $CurrentMsi 'UpgradeCode'
$OldVersion = MsiProperty $CurrentMsi 'ProductVersion'
$NewVersion = MsiProperty $NextMsi 'ProductVersion'
$script:RunKey = (MsiQuery $CurrentMsi "SELECT ``Key`` FROM ``Registry`` WHERE ``Name`` = 'Palisade'")[0]
$osKey = (MsiQuery $CurrentMsi "SELECT ``Key`` FROM ``RegLocator`` WHERE ``Name`` = 'InstallationType'")[0]
$script:ServerCore = (RegValue "HKLM:\$osKey" 'InstallationType') -eq 'Server Core'
if ($ContainerLayer -and -not $RequireServerCore2022) { throw 'ContainerLayer requires the Server Core 2022 guest' }
if ($RequireServerCore2022) {
  if (-not $script:ServerCore -or (RegValue "HKLM:\$osKey" 'CurrentBuildNumber') -ne '20348') {
    throw 'expected Windows Server Core 2022, build 20348'
  }
}
Write-Host "installation type: $(RegValue "HKLM:\$osKey" 'InstallationType')"
Write-Host "package $CurrentMsi ($OldVersion), upgrade $NextMsi ($NewVersion), upgrade code $UpgradeCode"

# --- The package itself --------------------------------------------------
Check ((MsiProperty $NextMsi 'UpgradeCode') -eq $UpgradeCode) 'both packages share the upgrade code'
Check ((MsiProperty $NextMsi 'ProductCode') -ne (MsiProperty $CurrentMsi 'ProductCode')) 'each build has its own product code'
Check ([version]$NewVersion -gt [version]$OldVersion) 'the upgrade package has the higher version'
$hidden = (MsiProperty $CurrentMsi 'MsiHiddenProperties') -split ';'
Check ($hidden -contains 'ENROLL_TOKEN') 'ENROLL_TOKEN is in MsiHiddenProperties'
Check ($hidden -contains 'PROXYUSER') 'PROXYUSER is in MsiHiddenProperties'
Check ($hidden -contains 'PROXYPASS') 'PROXYPASS is in MsiHiddenProperties'
Check ($hidden -contains 'ALLOW_UNINSTALL') 'ALLOW_UNINSTALL is in MsiHiddenProperties'
Check ($hidden -contains 'UNLOCK_TOKEN') 'UNLOCK_TOKEN is in MsiHiddenProperties'
# File names are stored as `short|long`.
$rows = MsiQuery $CurrentMsi 'SELECT `FileName` FROM `File`'
$files = @($rows | ForEach-Object { ($_ -split '\|', 2)[-1] })
Check (@($files | Where-Object { $_ -match '\.pdb$' }).Count -eq 0) 'no PDB is packaged'
$expectedFiles = @('palisade-agent.exe', 'palisade-updater.exe', 'palisade-session.exe', 'palisade-tray.exe', 'pal.exe')
# Only the watchdog component is conditional in the package.
$WatchdogShipped = $files -contains 'palisade-watchdog.exe'
if ($WatchdogShipped) { $expectedFiles += 'palisade-watchdog.exe' }
$expectedPackaged = $expectedFiles + @('Palisade-Agent.man')
Check (@(Compare-Object $expectedPackaged $files).Count -eq 0) "exactly the shipped executables and event-log manifest are packaged ($($files -join ', '))"
$ca = MsiQuery $CurrentMsi 'SELECT `Action` FROM `CustomAction`'
# The service-control custom actions: recovery actions, failure-actions flag,
# and restricted RequiredPrivileges for the agent and, when shipped, the watchdog.
$serviceActions = @($ca | Where-Object { $_ -like 'Configure*Recovery*' -or $_ -like 'Configure*Privileges' })
$manifestActions = @('RegisterEventLogManifest', 'UnregisterEventLogManifest')
$agentActions = @(
  'SealGoldenImage', 'ImportBootstrapConfig', 'StageOfflinePolicy',
  'StashEnrollToken', 'StashProxyAuth', 'KeepServiceTransport', 'UnlockCustomStore', 'AuthorizeRecoveryV2',
  'UnlockForUninstall', 'DeregisterOnUninstall', 'PurgeDataOnUninstall',
  'AuthorizeDowngrade', 'UnlockForUpgrade'
)
$types = @($ca | Where-Object { $serviceActions -notcontains $_ -and $manifestActions -notcontains $_ -and $agentActions -notcontains $_ } | ForEach-Object {
  (MsiQuery $CurrentMsi "SELECT ``Type`` FROM ``CustomAction`` WHERE ``Action`` = '$_'")[0]
})
# Type 51 sets a property, type 35 sets a directory and type 19 shows an error
# and stops; every custom action besides sc.exe and palisade-agent.exe hooks
# must be one of those.
Check (@($types | Where-Object { ([int]$_ -band 0x3f) -notin 51, 35, 19 }).Count -eq 0) "custom actions only set properties/directories or stop with an error ($($ca -join ', '))"
$uiSearch = MsiQuery $CurrentMsi "SELECT ``Action`` FROM ``InstallUISequence`` WHERE ``Action`` = 'AppSearch'"
Check ($uiSearch.Count -eq 0) 'the unelevated user-interface sequence does not read the protected settings key'
# Every property-setting custom action (type 51) applies a kept setting or
# the MODE default, so none may run in the unelevated UI sequence.
$kept = MsiQuery $CurrentMsi 'SELECT `Action` FROM `CustomAction` WHERE `Type` = 51'
Check ($kept.Count -ge 8) "the kept settings and MODE are set by custom actions ($($kept -join ', '))"
$uiActions = MsiQuery $CurrentMsi 'SELECT `Action` FROM `InstallUISequence`'
$uiSet = @($uiActions | Where-Object { $kept -contains $_ })
Check ($uiSet.Count -eq 0) "kept settings and MODE are applied in the elevated execute sequence only ($($uiSet -join ', '))"
$exec = MsiQuery $CurrentMsi 'SELECT `Action` FROM `InstallExecuteSequence`'
Check (@($kept | Where-Object { $exec -notcontains $_ }).Count -eq 0) 'every kept setting is applied in the execute sequence'
$schedule = MsiQuery $CurrentMsi "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action`` = 'RemoveExistingProducts'"
$initialize = MsiQuery $CurrentMsi "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action`` = 'InstallInitialize'"
Check ([int]$schedule[0] -gt [int]$initialize[0] -and [int]$schedule[0] -lt [int]$initialize[0] + 10) 'the old version is removed inside the install transaction'
# Nothing may write the install script before the old version is removed:
# Windows Installer fails such an upgrade with error 2613. Only immediate
# actions (no 0x400 in-script bit) may sit between InstallInitialize and
# RemoveExistingProducts; ICE63 only warns about it.
# `MsiQuery` already returns one array (`, $rows`): `@()` around it would
# nest it, and the filter would see one array, never an action name.
$between = MsiQuery $CurrentMsi "SELECT ``Action`` FROM ``InstallExecuteSequence`` WHERE ``Sequence`` > $([int]$initialize[0]) AND ``Sequence`` < $([int]$schedule[0])"
$scripted = @($between | Where-Object {
  $t = MsiQuery $CurrentMsi "SELECT ``Type`` FROM ``CustomAction`` WHERE ``Action`` = '$_'"
  $t.Count -eq 0 -or ([int]$t[0] -band 0x400) -ne 0
})
Check ($scripted.Count -eq 0) "nothing writes the install script before the old version is removed ($($between -join ', '))"
$targets = @($serviceActions | ForEach-Object {
  (MsiQuery $CurrentMsi "SELECT ``Target`` FROM ``CustomAction`` WHERE ``Action`` = '$_'")[0]
})
$badTargets = @($targets | Where-Object { -not ($_.StartsWith('"[System64Folder]sc.exe" failure PalisadeAgent ') -or $_.StartsWith('"[System64Folder]sc.exe" failureflag PalisadeAgent ') -or $_.StartsWith('"[System64Folder]sc.exe" privs PalisadeAgent ') -or $_.StartsWith('"[System64Folder]sc.exe" failure PalisadeWatchdog ') -or $_.StartsWith('"[System64Folder]sc.exe" failureflag PalisadeWatchdog ') -or $_.StartsWith('"[System64Folder]sc.exe" privs PalisadeWatchdog ')) })
Check ($serviceActions.Count -ge 3 -and $badTargets.Count -eq 0) "the other custom actions only run the system service-control tool on the two services ($($targets -join '; '))"
Check (($serviceActions.Count -eq 6) -eq $WatchdogShipped) "the watchdog's recovery and privileges are set exactly when its executable is packaged ($($serviceActions -join ', '))"
# The enrolment token's hand-over (#57): the installed agent, deferred, as
# SYSTEM, with its target hidden from the log (0x2000) and its exit code
# checked.
# `MsiQuery` already returns its rows as one array (`, $rows`); wrapping
# it in `@()` again would nest it, making `$stash[0]` an array.
$stash = MsiQuery $CurrentMsi 'SELECT `Target` FROM `CustomAction` WHERE `Action` = ''StashEnrollToken'''
$stashType = MsiQuery $CurrentMsi 'SELECT `Type` FROM `CustomAction` WHERE `Action` = ''StashEnrollToken'''
Check ($stash.Count -eq 1 -and $stash[0] -eq '"[INSTALLFOLDER]palisade-agent.exe" --stash-enroll-token=[ENROLL_TOKEN]') "the token hand-over runs the installed agent ($stash)"
# 0x2000 hide target, 0x0800 no impersonation, 0x0400 deferred, 0x40
# ignore exit code must be clear.
Check ($stashType.Count -eq 1 -and ([int]$stashType[0] -band 0x2c40) -eq 0x2c00) "the token hand-over is deferred, as SYSTEM, checked, with a hidden target (type $stashType)"
# The proxy credentials hand-over (#57): deferred, as SYSTEM, checked, hidden.
$stashProxy = MsiQuery $CurrentMsi 'SELECT `Target` FROM `CustomAction` WHERE `Action` = ''StashProxyAuth'''
$stashProxyType = MsiQuery $CurrentMsi 'SELECT `Type` FROM `CustomAction` WHERE `Action` = ''StashProxyAuth'''
Check ($stashProxy.Count -eq 1 -and $stashProxy[0] -eq '"[INSTALLFOLDER]palisade-agent.exe" "--stash-proxy-auth=[PROXYUSER]:[PROXYPASS]"') "the proxy auth hand-over runs the installed agent ($stashProxy)"
Check ($stashProxyType.Count -eq 1 -and ([int]$stashProxyType[0] -band 0x2c40) -eq 0x2c00) "the proxy auth hand-over is deferred, as SYSTEM, checked, with a hidden target (type $stashProxyType)"
# The break-glass unlock (#222, #57): the installed agent, with its target
# hidden. Removal's is deferred, as SYSTEM, and checks the exit code (a
# refused token blocks it). Downgrade's is immediate, before InstallInitialize,
# and checks the exit code (an unsigned downgrade is always refused). The
# upgrade's is immediate, before InstallInitialize (a deferred one before
# RemoveExistingProducts fails the upgrade with error 2613), and ignores the
# exit code (an older agent may not know the switch, and the service's stop
# gate is what blocks an upgrade).
foreach ($u in @(
  @{ Name = 'UnlockForUninstall'; Switch = '--unlock-uninstall'; Mask = 0x2c00 },
  @{ Name = 'AuthorizeDowngrade'; Switch = '--unlock-downgrade'; Mask = 0x2000 },
  @{ Name = 'UnlockForUpgrade'; Switch = '--unlock-stop'; Mask = 0x2040 }
)) {
  $target = MsiQuery $CurrentMsi "SELECT ``Target`` FROM ``CustomAction`` WHERE ``Action`` = '$($u.Name)'"
  $type = MsiQuery $CurrentMsi "SELECT ``Type`` FROM ``CustomAction`` WHERE ``Action`` = '$($u.Name)'"
  Check ($target.Count -eq 1 -and $target[0] -eq "`"[INSTALLFOLDER]palisade-agent.exe`" $($u.Switch)=[UNLOCK_TOKEN]") "$($u.Name) runs the installed agent ($target)"
  Check ($type.Count -eq 1 -and ([int]$type[0] -band 0x2c40) -eq $u.Mask) "$($u.Name) has the expected scheduling and a hidden target (type $type)"
}
$binaries = MsiQuery $CurrentMsi 'SELECT `Name` FROM `Binary`'
Check ($binaries.Count -eq 1 -and $binaries[0] -eq 'KeepTransport') 'only the service settings migration script is embedded'
foreach ($action in 'KeepServiceTransport', 'UnlockCustomStore', 'AuthorizeRecoveryV2') {
  $type = MsiQuery $CurrentMsi "SELECT ``Type`` FROM ``CustomAction`` WHERE ``Action`` = '$action'"
  Check (($type[0] -band 0x047f) -eq 5) "$action is an immediate, checked JScript action"
}

$recoveryCondition = MsiQuery $CurrentMsi "SELECT ``Condition`` FROM ``InstallExecuteSequence`` WHERE ``Action`` = 'AuthorizeRecoveryV2'"
Check ($recoveryCondition.Count -eq 1 -and $recoveryCondition[0] -eq 'PALISADE_RECOVERY') 'every recovery selector requires the checked installed verifier'

# --- Refused before anything is installed ---------------------------------
$r = Msiexec 'bad-mode' @('/i', "`"$CurrentMsi`"", 'MODE=strict')
Check ($r.Code -eq 1603) 'an unknown MODE is refused'
$r = Msiexec 'bad-url' @('/i', "`"$CurrentMsi`"", 'SERVER_URL=http://palisade.invalid')
Check ($r.Code -eq 1603) 'a non-HTTPS SERVER_URL is refused'
$r = Msiexec 'bad-custom-dir' @('/i', "`"$CurrentMsi`"", 'INSTALLDIR=C:\Temp\PalisadeCustom')
Check ($r.Code -eq 1603) 'INSTALLDIR without ALLOWCUSTOMDIR=1 is refused'
$r = Msiexec 'bad-telemetry' @('/i', "`"$CurrentMsi`"", 'TELEMETRYLEVEL=verbose')
Check ($r.Code -eq 1603) 'an unknown TELEMETRYLEVEL is refused'
$r = Msiexec 'bad-initial-mode' @('/i', "`"$CurrentMsi`"", 'INITIALMODE=enforce')
Check ($r.Code -eq 1603) 'an unknown INITIALMODE is refused'
$r = Msiexec 'bad-pin' @('/i', "`"$CurrentMsi`"", 'CA_PIN=md5/00')
Check ($r.Code -eq 1603) 'a CA_PIN of another kind is refused'
$r = Msiexec 'bad-loglevel' @('/i', "`"$CurrentMsi`"", 'LOGLEVEL=loud')
Check ($r.Code -eq 1603) 'an unknown LOGLEVEL is refused'
$r = Msiexec 'bad-enable-ppl' @('/i', "`"$CurrentMsi`"", 'PALISADE_ENABLE_PPL=yes')
Check ($r.Code -eq 1603) 'a PALISADE_ENABLE_PPL other than 0 or 1 is refused'
Check ((Installed $UpgradeCode).Count -eq 0) 'nothing is installed after a refused install'

# --- Install --------------------------------------------------------------
$Pin = 'sha256/' + ('ab' * 32)
$installArgs = @('/i', "`"$CurrentMsi`"", 'SERVER_URL=https://palisade.invalid/', "CA_PIN=$Pin", 'GROUP_KEY=smoke', 'PROXY=system')
$r = Msiexec 'install' ($installArgs + "ENROLL_TOKEN=$Canary")
$tokenStored = $r.Code -eq 0
if ($ContainerLayer -and -not $tokenStored) {
  # Windows container layers may not expose a physical volume whose file-owner
  # evidence this agent trusts. Only the token handoff can take this path.
  $details = Get-Content -Raw -LiteralPath $r.Log
  Require ($r.Code -eq 1603 -and $details.Contains('CustomAction StashEnrollToken returned actual error code 1')) 'filesystem bootstrap token refused by its checked custom action' $r
  NoCanary $r.Log 'refused filesystem token'
  Check ($details -match 'ENROLL_TOKEN = \*+') 'the refused token is masked in the verbose log'
  Require ((Installed $UpgradeCode).Count -eq 0) 'refused token install rolled back' $r
  $r = Msiexec 'install-without-filesystem-token' $installArgs
}
Require ($r.Code -eq 0) 'silent install succeeds' $r
NoCanary $r.Log 'install'
if ($tokenStored) {
  Check ((Get-Content -Raw $r.Log) -match 'ENROLL_TOKEN = \*+') 'the verbose log shows the token masked'
}

$svc = Get-CimInstance Win32_Service -Filter "Name = '$Service'"
Require ($null -ne $svc) 'the service is registered' $null
Check ($svc.State -eq 'Running') "the service is running ($($svc.State))"
if ($script:ServerCore) {
  $channels = @(& (Join-Path $env:SystemRoot 'System32\wevtutil.exe') el)
  Require ($LASTEXITCODE -eq 0) 'Server Core lists its registered event channels' $null
  $msiChannels = @($channels -like '*/MSI and Script')
  Write-Host "Server Core registered MSI and Script channels: $($msiChannels.Count)"
  if ($msiChannels.Count -eq 0) {
    $journal = Join-Path $DataDir 'eventlog.sqlite3'
    $snapshotPath = Join-Path $DataDir 'health.json'
    $pipeline = $null
    $serviceReady = (Get-Process -Id $svc.ProcessId).StartTime.ToUniversalTime().AddSeconds(5)
    $deadline = [DateTime]::UtcNow.AddSeconds(80)
    do {
      if ((Test-Path -LiteralPath $journal) -and (Test-Path -LiteralPath $snapshotPath)) {
        $snapshot = Get-Content -LiteralPath $snapshotPath -Raw | ConvertFrom-Json
        # Use a sample from this process after a complete discovery interval.
        $sample = ([DateTimeOffset]$snapshot.written_at).UtcDateTime
        $journalReady = (Get-Item -LiteralPath $journal).CreationTimeUtc.AddSeconds(5)
        if ($sample -ge $serviceReady -and $sample -ge $journalReady) {
          $pipeline = $snapshot.detail.subsystems | Where-Object { $_.name -eq 'event-pipeline' } | Select-Object -First 1
        }
      }
      if ($null -eq $pipeline) { Start-Sleep -Milliseconds 250 }
    } while ($null -eq $pipeline -and [DateTime]::UtcNow -lt $deadline)
    Require ($null -ne $pipeline) 'Server Core starts the native journal and reports pipeline health with MSI and Script absent' $null
    $message = $pipeline.PSObject.Properties['message']
    Check ($pipeline.status -ne 'fail' -and ($null -eq $message -or $message.Value -notlike '*MSI and Script*')) 'the absent optional channel causes no pipeline startup error'
  }
}
Check ($svc.StartMode -eq 'Auto') 'the service starts automatically'
Check (-not $svc.DelayedAutoStart) 'the service does not use delayed start (#56)'
Check ($svc.StartName -eq 'LocalSystem') "the service runs as LocalSystem ($($svc.StartName))"
Check ($svc.PathName -like "*palisade-agent.exe*--service*") "the service command line ($($svc.PathName))"
Check ($svc.DisplayName -eq 'Palisade Agent' -and $svc.Description -like 'Palisade*') 'display name and description'
function CheckRecovery([string] $Name) {
  $failure = (sc.exe qfailure $Name) -join "`n"
  Check ($failure -match 'RESTART -- Delay = 1000 milliseconds' -and $failure -match 'RESTART -- Delay = 5000 milliseconds' -and $failure -match 'RESTART -- Delay = 30000 milliseconds' -and $failure -notmatch 'Delay = 0 milliseconds') "$Name restarts after 1, 5 and 30 seconds"
  Check ($failure -match 'RESET_PERIOD \(in seconds\)\s*:\s*86400') "$Name resets its failure count after a day"
  Check (((sc.exe qfailureflag $Name) -join "`n") -match 'FAILURE_ACTIONS_ON_NONCRASH_FAILURES\s*:\s*TRUE') "$Name recovers from non-crash failures too"
}
CheckRecovery $Service
if ($WatchdogShipped) {
  $wd = Get-CimInstance Win32_Service -Filter "Name = 'PalisadeWatchdog'"
  Check ($null -ne $wd -and $wd.State -eq 'Running' -and $wd.StartMode -eq 'Auto' -and -not $wd.DelayedAutoStart -and $wd.StartName -eq 'LocalSystem') 'the watchdog service is registered, running and starts automatically'
  CheckRecovery 'PalisadeWatchdog'
} else {
  Check ($null -eq (Get-Service 'PalisadeWatchdog' -ErrorAction SilentlyContinue)) 'no watchdog service is registered without its executable'
}
Check (((sc.exe qsidtype $Service) -join "`n") -match 'UNRESTRICTED') 'the service SID type is unrestricted'

foreach ($name in $expectedFiles) {
  $file = Join-Path $InstallDir $name
  if ($name -eq 'palisade-tray.exe' -and $script:ServerCore) {
    Check (-not (Test-Path $file)) 'Server Core omits the notifier binary'
    continue
  }
  Check (Test-Path $file) "$name is installed"
  $info = (Get-Item $file).VersionInfo
  Check ($info.CompanyName -eq 'Palisade Project' -and $info.ProductName -eq 'Palisade') "$name names the company and product"
  Check ($info.OriginalFilename -eq $name) "$name OriginalFilename"
  Check ($info.FileVersion -eq "$OldVersion.0") "$name FileVersion $($info.FileVersion)"
  Check ($info.ProductVersion -like "*+g*") "$name ProductVersion has the commit ($($info.ProductVersion))"
  $machine = PeMachine $file
  $want = if ($Arch -eq 'arm64') { 0xAA64 } else { 0x8664 }
  Check ($machine -eq $want) ("$name is built for $Arch (machine 0x{0:X4})" -f $machine)
}
Check (Test-Path (Join-Path $InstallDir 'Palisade-Agent.man')) 'Palisade-Agent.man is installed'
Check (@(Get-ChildItem $InstallDir -Filter '*.pdb').Count -eq 0) 'no PDB is installed'
$version = & (Join-Path $InstallDir 'palisade-agent.exe') --version
Check ($LASTEXITCODE -eq 0 -and $version -like 'palisade-agent *') "the agent runs natively ($version)"

function CheckDataAcl([string] $Dir) {
  $acl = Get-Acl $Dir
  Check ($acl.AreAccessRulesProtected) "$Dir does not inherit permissions"
  Check ($acl.Owner -eq 'NT AUTHORITY\SYSTEM') "$Dir is owned by SYSTEM ($($acl.Owner))"
  $rules = @($acl.Access | ForEach-Object { "$($_.AccessControlType):$($_.IdentityReference)=$($_.FileSystemRights)" } | Sort-Object -Unique)
  Check (($rules -join ',') -eq 'Allow:BUILTIN\Administrators=FullControl,Allow:NT AUTHORITY\SYSTEM=FullControl') "$Dir is SYSTEM and Administrators only ($($rules -join ', '))"
}
CheckDataAcl $DataDir
foreach ($sub in 'policy', 'queue', 'logs') {
  $dir = Join-Path $DataDir $sub
  Check (Test-Path $dir) "$dir exists"
  CheckDataAcl $dir
}
$keyAcl = Get-Acl $SettingsKey
$keyRules = @($keyAcl.Access | ForEach-Object { "$($_.AccessControlType):$($_.IdentityReference)" } | Sort-Object -Unique)
Check ($keyAcl.AreAccessRulesProtected -and ($keyRules -join ',') -eq 'Allow:BUILTIN\Administrators,Allow:NT AUTHORITY\SYSTEM') "the settings key is SYSTEM and Administrators only ($($keyRules -join ', '))"
Check ((Setting 'ServerUrl') -eq 'https://palisade.invalid/') 'SERVER_URL is stored'
Check ((Setting 'CaPin') -eq $Pin) 'CA_PIN is stored'
Check ($null -eq (Setting 'EnrollToken')) 'ENROLL_TOKEN is not written to the registry'
$protected = Join-Path $DataDir 'enroll.token.dpapi'
if ($tokenStored) {
  Check (Test-Path $protected) 'the enrolment token is stored for the agent'
  $bytes = [IO.File]::ReadAllBytes($protected)
  Check (-not ([Text.Encoding]::ASCII.GetString($bytes).Contains($Canary)) -and -not ([Text.Encoding]::Unicode.GetString($bytes).Contains($Canary))) 'the stored token is not in clear text'
  Add-Type -AssemblyName System.Security
  $entropy = [Text.Encoding]::ASCII.GetBytes('palisade-enroll-token-v1')
  $opened = [Security.Cryptography.ProtectedData]::Unprotect($bytes, $entropy, 'LocalMachine')
  Check ([Text.Encoding]::ASCII.GetString($opened) -eq $Canary) 'the stored token is the one given, protected for this machine'
  $tokenAcl = Get-Acl $protected
  $tokenRules = @($tokenAcl.Access | ForEach-Object { "$($_.AccessControlType):$($_.IdentityReference)" } | Sort-Object -Unique)
  Check (($tokenRules -join ',') -eq 'Allow:BUILTIN\Administrators,Allow:NT AUTHORITY\SYSTEM') "the stored token is SYSTEM and Administrators only ($($tokenRules -join ', '))"
} else {
  # Distinguish fail-closed volume evidence from any unrelated custom-action
  # error. The installed agent never prints the generated test token.
  $stderr = Join-Path $Logs 'filesystem-bootstrap-refusal.log'
  $agent = Join-Path $InstallDir 'palisade-agent.exe'
  $probe = Start-Process -FilePath $agent -ArgumentList "--stash-enroll-token=$Canary" -RedirectStandardError $stderr -Wait -PassThru
  $reason = Get-Content -Raw -LiteralPath $stderr
  Require ($probe.ExitCode -eq 1 -and $reason.Contains('the data folder can be written by someone other than SYSTEM and administrators')) 'agent refuses filesystem token when the layer cannot establish a trusted DACL' $null
  NoCanary $stderr 'bootstrap refusal'
  Check (-not (Test-Path $protected)) 'refused token leaves no credential file'
}
Check ((Setting 'GroupKey') -eq 'smoke') 'GROUP_KEY is stored'
Check ((Setting 'Proxy') -eq 'system') 'PROXY is stored'
Check ((Setting 'Mode') -eq 'audit') 'MODE defaults to audit'
Check ($null -eq (Setting 'SkipEnroll')) 'SKIP_ENROLL is not set'
if (NotifierExpected) {
  Check ((RunValue) -eq "`"$InstallDir\palisade-tray.exe`"") 'the notifier starts at sign-in'
} else {
  Check ($null -eq (RunValue)) 'Server Core: the notifier does not start at sign-in'
}
Check (-not ((MachinePath) -split ';' | Where-Object { $_.TrimEnd('\') -eq $InstallDir })) 'the install folder is not on PATH by default'

# State the agent would have written, which no install step may remove.
$state = Join-Path $DataDir 'policy\smoke-state.txt'
Set-Content -Path $state -Value 'kept across upgrades'

# --- Upgrade --------------------------------------------------------------
$serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$Service"
$customData = Join-Path $DataDir 'custom data'
$transport = [ordered]@{
  PALISADE_DATA_DIR = $customData
  PALISADE_PROXY = 'http://proxy.invalid:3128'
  NO_PROXY = 'localhost,.test'
  PALISADE_CRYPTO_PROFILE = 'asd-strict'
  PALISADE_TRANSPORT_TRUST = 'pinned'
  PALISADE_REQUIRE_HARDWARE_KEY = 'true'
}
$block = @($transport.Keys | ForEach-Object { "$_=$($transport[$_])" })
$block += @("PALISADE_REGCODE=$Canary", "PROXYPASS=$Canary", "UNRELATED=$Canary")
New-ItemProperty -Path $serviceKey -Name Environment -PropertyType MultiString -Value @("PALISADE_PROXY=http://user:${Canary}@proxy.invalid:3128") -Force | Out-Null
$r = Msiexec 'upgrade-invalid-transport' @('/i', "`"$NextMsi`"")
Require ($r.Code -eq 1603) 'credential-bearing service proxy blocks replacement' $r
NoCanary $r.Log 'invalid transport'
Set-ItemProperty -Path $serviceKey -Name Environment -Value $block
$r = Msiexec 'upgrade' @('/i', "`"$NextMsi`"")
Require ($r.Code -eq 0) 'the upgrade succeeds' $r
NoCanary $r.Log 'upgrade'
$products = Installed $UpgradeCode
Check ($products.Count -eq 1) "one product is installed after the upgrade ($($products.Count))"
$installer = New-Object -ComObject WindowsInstaller.Installer
$installedVersion = $installer.GetType().InvokeMember('ProductInfo', 'GetProperty', $null, $installer, @($products[0], 'VersionString'))
Check ($installedVersion -eq $NewVersion) "the upgraded version is installed ($installedVersion)"
foreach ($name in $transport.Keys) {
  Check ((Setting $name) -ceq $transport[$name]) "the upgrade keeps service setting $name"
}
Check ($null -eq (RegValue $serviceKey 'Environment')) 'the replacement service receives no copied bootstrap block'
Check ($null -eq (Setting 'PALISADE_REGCODE') -and $null -eq (Setting 'PROXYPASS') -and $null -eq (Setting 'UNRELATED')) 'only allowlisted transport settings migrate'
Check ((Get-Content $state) -eq 'kept across upgrades') 'ProgramData state survives the upgrade'
Check ((Test-Path $protected) -eq $tokenStored) 'an upgrade preserves whether a protected enrolment token exists'
Check ((Setting 'ServerUrl') -eq 'https://palisade.invalid/') 'the upgrade keeps SERVER_URL'
Check ((Setting 'CaPin') -eq $Pin) 'the upgrade keeps CA_PIN'
Check ((Setting 'GroupKey') -eq 'smoke' -and (Setting 'Proxy') -eq 'system' -and (Setting 'Mode') -eq 'audit') 'the upgrade keeps GROUP_KEY, PROXY and MODE'
Check ((Get-Service $Service).Status -eq 'Running') 'the service runs after the upgrade'
Check ((Get-Item (Join-Path $InstallDir 'pal.exe')).VersionInfo.FileVersion -eq "$NewVersion.0") 'the upgraded binaries are in place'

# --- Settings changed by a maintenance reinstall ---------------------------
$r = Msiexec 'reinstall-bad-url' @('/i', "`"$NextMsi`"", 'REINSTALL=ALL', 'REINSTALLMODE=amus', 'SERVER_URL=http://palisade.invalid')
Check ($r.Code -eq 1603) "a reinstall with a plain-HTTP SERVER_URL is refused ($($r.Code))"
Check ((Setting 'ServerUrl') -eq 'https://palisade.invalid/') 'the refused reinstall keeps SERVER_URL'
$r = Msiexec 'reinstall-no-tray' @('/i', "`"$NextMsi`"", 'REINSTALL=ALL', 'REINSTALLMODE=amus', 'NO_TRAY=1')
Require ($r.Code -eq 0) 'a reinstall with NO_TRAY=1 succeeds' $r
Check ((Setting 'PALISADE_DATA_DIR') -ceq $customData -and (Setting 'NO_PROXY') -eq 'localhost,.test') 'repair retains migrated settings after the SCM block is gone'
Check ($null -eq (RunValue)) 'a reinstall with NO_TRAY=1 removes the sign-in entry'
$r = Msiexec 'reinstall-tray' @('/i', "`"$NextMsi`"", 'REINSTALL=ALL', 'REINSTALLMODE=amus', 'NO_TRAY=0')
Require ($r.Code -eq 0) 'a reinstall with NO_TRAY=0 succeeds' $r
Check (($null -ne (RunValue)) -eq (NotifierExpected)) 'a reinstall with NO_TRAY=0 restores the sign-in entry (not on Server Core)'

# --- Downgrade is refused -------------------------------------------------
$r = Msiexec 'downgrade' @('/i', "`"$CurrentMsi`"")
Check ($r.Code -eq 1603) "a downgrade is refused ($($r.Code))"
Check ((Get-Content -Raw $r.Log) -match 'A newer version of Palisade is already installed') 'the downgrade log explains why'
Check ((Installed $UpgradeCode).Count -eq 1 -and (Get-Service $Service).Status -eq 'Running') 'the refused downgrade changes nothing'
$r = Msiexec 'downgrade-no-journal' @('/i', "`"$CurrentMsi`"", 'ALLOWDOWNGRADE=1', 'PALISADE_RECOVERY=019a0000-0000-7000-8000-000000000001')
Check ($r.Code -eq 1603) "a recovery transaction without the locked journal is refused ($($r.Code))"
$r = Msiexec 'downgrade-unsigned' @('/i', "`"$CurrentMsi`"", 'ALLOWDOWNGRADE=1')
Check ($r.Code -eq 1603) "an unsigned ALLOWDOWNGRADE=1 downgrade is refused ($($r.Code))"
Check ((Installed $UpgradeCode).Count -eq 1 -and (Get-Service $Service).Status -eq 'Running') 'the refused unsigned downgrade changes nothing'

# --- Repair ---------------------------------------------------------------
Remove-Item (Join-Path $InstallDir 'pal.exe')
$r = Msiexec 'repair' @('/fa', "`"$NextMsi`"")
Require ($r.Code -eq 0) 'repair succeeds' $r
Check (Test-Path (Join-Path $InstallDir 'pal.exe')) 'repair restores a deleted binary'
Check ((Get-Content $state) -eq 'kept across upgrades') 'repair keeps ProgramData state'

# --- Remove ---------------------------------------------------------------
$r = Msiexec 'uninstall' @('/x', "`"$NextMsi`"")
Require ($r.Code -eq 0) 'silent uninstall succeeds' $r
Check ($null -eq (Get-Service $Service -ErrorAction SilentlyContinue)) 'the service is removed'
Check ($null -eq (Get-Service 'PalisadeWatchdog' -ErrorAction SilentlyContinue)) 'no watchdog service is left'
Check (-not (Test-Path $InstallDir)) 'the install folder is removed'
Check (-not (Test-Path $SettingsKey)) 'the settings key is removed'
Check ($null -eq (RunValue)) 'the sign-in entry is removed'
Check ((Installed $UpgradeCode).Count -eq 0) 'no product is registered'

# --- A folder planted before the install ---------------------------------
# What a standard user could do: create a data folder with an ACL that
# gives Users full control and does not inherit.
New-Item -ItemType Directory -Force (Join-Path $DataDir 'queue') | Out-Null
$planted = New-Object Security.AccessControl.DirectorySecurity
$planted.SetAccessRuleProtection($true, $false)
$planted.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule('BUILTIN\Users', 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
$planted.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
Set-Acl -Path (Join-Path $DataDir 'queue') -AclObject $planted

# --- The other switches ---------------------------------------------------
$r = Msiexec 'install-offline' @('/i', "`"$CurrentMsi`"", 'SKIP_ENROLL=1', 'NO_TRAY=1', 'ADD_TO_PATH=1', 'MODE=enforce')
Require ($r.Code -eq 0) 'offline install succeeds' $r
Check ((Setting 'SkipEnroll') -eq '1' -and $null -eq (Setting 'ServerUrl')) 'SKIP_ENROLL is stored, with no server'
CheckDataAcl (Join-Path $DataDir 'queue')
Check ((Setting 'Mode') -eq 'enforce') 'MODE is stored as given'
Check ($null -eq (RunValue)) 'NO_TRAY=1 leaves out the sign-in entry'
Check ([bool]((MachinePath) -split ';' | Where-Object { $_.TrimEnd('\') -eq $InstallDir })) 'ADD_TO_PATH=1 puts the install folder on PATH'
# With a break-glass token, as an administrator upgrading an enrolled
# device would (#222). Nothing is enrolled, so the agent allows it; the
# upgrade must still succeed (a deferred unlock before the old version's
# removal failed every such upgrade with error 2613), and the token must
# stay out of the log like the enrolment token.
New-Item -ItemType Directory -Force -Path $customData | Out-Null
New-ItemProperty -Path $serviceKey -Name Environment -PropertyType MultiString -Value @("PALISADE_DATA_DIR=$customData") -Force | Out-Null
$r = Msiexec 'upgrade-offline' @('/i', "`"$NextMsi`"", "UNLOCK_TOKEN=$Canary")
Require ($r.Code -eq 0) 'upgrading the offline install with an unlock token succeeds' $r
Check ((Setting 'PALISADE_DATA_DIR') -ceq $customData) 'offline upgrade redeems the grant against the custom store'
Check ((Setting 'SkipEnroll') -eq '1' -and (Setting 'Mode') -eq 'enforce' -and $null -eq (RunValue)) 'the upgrade keeps SKIP_ENROLL, MODE and NO_TRAY'
# A repair with the basic user interface. Windows Installer runs the
# user-interface sequence only for reduced and full UI, which need a
# person; the table checks above cover that sequence. This repair checks
# that a second elevated pass keeps the settings.
$all = @('/fa', "`"$NextMsi`"", '/qb!-', '/norestart', '/l*vx', "`"$(Join-Path $Logs 'repair-basic-ui.log')`"")
$p = Start-Process -FilePath msiexec.exe -ArgumentList $all -Wait -PassThru
Check ($p.ExitCode -eq 0) "a repair with the basic user interface succeeds ($($p.ExitCode))"
Check ((Setting 'Mode') -eq 'enforce' -and (Setting 'SkipEnroll') -eq '1') 'a basic-UI repair keeps MODE and SKIP_ENROLL'
# A damaged stored MODE must not block removal.
Set-ItemProperty -Path $SettingsKey -Name Mode -Value 'damaged'
Check ([bool]((MachinePath) -split ';' | Where-Object { $_.TrimEnd('\') -eq $InstallDir })) 'the upgrade keeps ADD_TO_PATH'
$r = Msiexec 'uninstall-offline' @('/x', "`"$NextMsi`"")
Require ($r.Code -eq 0) 'removing the offline install succeeds' $r
Check (-not ((MachinePath) -split ';' | Where-Object { $_.TrimEnd('\') -eq $InstallDir })) 'removal takes the install folder off PATH'

# --- The Application log --------------------------------------------------
$events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'MsiInstaller'; Id = 1033, 1034 } -MaxEvents 200 |
  Where-Object { $_.Message -like '*Palisade*' })
Check (@($events | Where-Object Id -eq 1033).Count -ge 1) 'installs are recorded in the Application log'
Check (@($events | Where-Object Id -eq 1034).Count -ge 1) 'removals are recorded in the Application log'

foreach ($log in Get-ChildItem $Logs -Filter '*.log') {
  NoCanary $log.FullName "log $($log.Name)"
}

if ($script:Failures -gt 0) {
  Write-Host "$($script:Failures) check(s) failed. Logs: $Logs"
  exit 1
}
Write-Host 'All package checks passed.'
