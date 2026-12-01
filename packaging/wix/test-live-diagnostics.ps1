<#
  Run on a disposable, elevated Windows runner with the test-CA-signed MSI
  already produced by the sign-test job. SKIP_ENROLL keeps this fixture offline.
#>
param([Parameter(Mandatory)] [string] $Dist)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$package = @(Get-ChildItem -LiteralPath $Dist -Filter 'Palisade-*-x64.msi')
if ($package.Count -ne 1) { throw 'Expected one signed x64 MSI' }
if (Get-Service PalisadeAgent -ErrorAction SilentlyContinue) { throw 'Requires a clean runner' }
$msi = $package[0].FullName
$pal = Join-Path $env:ProgramFiles 'Palisade\pal.exe'
$scratch = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
$installed = $false
$standardUser = $null
function Read-Live([string]$Exe, [string]$Request, [pscredential]$Caller) {
    $stdout = Join-Path $scratch 'stdout'
    $stderr = Join-Path $scratch 'stderr'
    $options = @{}
    if ($Caller) {
        $options.Credential = $Caller
        $options.WorkingDirectory = $env:SystemRoot
    }
    $proc = Start-Process @options -FilePath $Exe -ArgumentList @('agent', $Request, '--json') -PassThru -NoNewWindow -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    if (-not $proc.WaitForExit(30000)) {
        $proc.Kill()
        $proc.WaitForExit()
        throw "The CLI exceeded its deadline for $Request"
    }
    $proc.WaitForExit() # Drain both redirected streams after process exit.
    [pscustomobject]@{ Code=$proc.ExitCode; Out=[IO.File]::ReadAllText($stdout); Err=[IO.File]::ReadAllText($stderr) }
}

try {
    $setup = Start-Process msiexec.exe -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart', 'SKIP_ENROLL=1', 'MODE=audit') -Wait -PassThru
    if ($setup.ExitCode -ne 0) { throw "Install returned $($setup.ExitCode)" }
    $installed = $true
    $states = @('starting','running','degraded','stopping','stopped','updating','safe_mode','fail_safe')
    # The SCM starts before the diagnostic subsystem publishes its listener.
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    do {
        $coarse = Read-Live $pal status
        if ($coarse.Code -eq 0) { break }
        Start-Sleep -Milliseconds 600
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($coarse.Code -ne 0) { throw "Coarse read failed: $($coarse.Err)" }
    $state = $coarse.Out | ConvertFrom-Json
    if (($state.PSObject.Properties.Name -join ',') -ne 'state' -or $state.state -notin $states) {
        throw 'Coarse status must contain only an enumerated state'
    }

    # Allow the challenge to use both slots in the next per-SID rate window.
    Start-Sleep -Milliseconds 600
    $detail = Read-Live $pal subsystems
    if ($detail.Code -ne 0) { throw "Installed signed admin read failed: $($detail.Err)" }
    $report = $detail.Out | ConvertFrom-Json
    if ((($report.PSObject.Properties.Name | Sort-Object) -join ',') -ne 'state,subsystems' -or $report.state -notin $states) { throw 'Invalid subsystem report' }
    if ('ipc' -notin $report.subsystems.name -or $report.subsystems.Count -gt 64) { throw 'Missing live IPC check or too many rows' }
    foreach ($row in $report.subsystems) {
        if ((($row.PSObject.Properties.Name | Sort-Object) -join ',') -ne 'name,restarts,status' -or $row.status -notin @('ok','warn','fail') -or $row.restarts -lt 0) { throw 'Invalid subsystem row' }
    }

    # The identical signed image launched from another location can authenticate
    # the service for coarse status. Detail still requires the installed image.
    $copy = Join-Path $scratch 'pal.exe'
    Copy-Item -LiteralPath $pal -Destination $copy
    Start-Sleep -Milliseconds 600
    $allowed = Read-Live $copy status
    if ($allowed.Code -ne 0 -or ($allowed.Out | ConvertFrom-Json).state -notin $states) { throw 'Copied CLI could not read coarse state' }
    Start-Sleep -Milliseconds 600
    $denied = Read-Live $copy subsystems
    if ($denied.Code -eq 0 -or $denied.Out -ne '' -or $denied.Err -notmatch 'diagnostic request denied by the service') {
        throw 'Detail must be refused by the live service for a copied CLI'
    }
    # Log on a disposable standard local user through CreateProcessWithLogonW.
    # This exercises the real process and pipe ACLs for a non-administrator.
    $userName = 'palDiag' + [guid]::NewGuid().ToString('N').Substring(0,10)
    $password = ConvertTo-SecureString ('aA!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $standardUser = New-LocalUser -Name $userName -Password $password -Description 'Disposable diagnostics fixture'
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    if ($standardUser.SID -notin @(Get-LocalGroupMember -Group $users).SID) {
        Add-LocalGroupMember -Group $users -Member $standardUser
    }
    $caller = [pscredential]::new("$env:COMPUTERNAME\$userName", $password)
    $coarse = Read-Live $pal status $caller
    if ($coarse.Code -ne 0 -or ($coarse.Out | ConvertFrom-Json).state -notin $states) { throw "Standard user's coarse read failed: $($coarse.Err)" }
    Start-Sleep -Milliseconds 600
    $denied = Read-Live $pal subsystems $caller
    if ($denied.Code -eq 0 -or $denied.Out -ne '' -or $denied.Err -notmatch 'diagnostic request denied by the service') {
        throw 'The live service must refuse detail to a standard user with the installed binary'
    }
    Write-Host 'Signed installed CLI and service passed live diagnostics and caller privacy checks.'
} finally {
    if ($standardUser) { Remove-LocalUser -SID $standardUser.SID }
    Remove-Item -LiteralPath $scratch.FullName -Recurse -Force
    if ($installed) {
        $removed = Start-Process msiexec.exe -ArgumentList @('/x', "`"$msi`"", '/qn', '/norestart') -PassThru -Wait
        if ($removed.ExitCode -ne 0) { throw "Fixture uninstall returned $($removed.ExitCode)" }
    }
}
