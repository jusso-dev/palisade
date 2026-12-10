<#
.SYNOPSIS
  Checks the agent service's protection on a THROWAWAY VM (#221, ADR 0021).

.DESCRIPTION
  As an elevated administrator, tries to stop, open, write into and attach
  a debugger to the Palisade agent service, and asserts the outcome:

    -Expect Protected    every attempt fails (PPL on)
    -Expect Unprotected  every attempt succeeds (PPL off, the control)

  The final attempts (taskkill, sc stop) really stop an unprotected agent,
  which is why this only runs with -ThrowawayVm on a virtual machine. It
  also times `sc start` to RUNNING. Results go to -Out as JSON for
  results.md. Exit code 0 when every expectation holds, 1 otherwise.

.EXAMPLE
  .\verify-ppl.ps1 -ThrowawayVm -Expect Unprotected -Out C:\ppl-spike\off.json
  .\verify-ppl.ps1 -ThrowawayVm -Expect Protected -Out C:\ppl-spike\on.json
#>
[CmdletBinding()]
param(
  [switch]$ThrowawayVm,
  [Parameter(Mandatory)][ValidateSet('Protected', 'Unprotected')][string]$Expect,
  [string]$Service = 'PalisadeAgent',
  [string]$Out = 'C:\ppl-spike\verify.json'
)
$ErrorActionPreference = 'Stop'

if (-not $ThrowawayVm) { throw 'Refusing to run without -ThrowawayVm.' }
$system = Get-CimInstance Win32_ComputerSystem
# A guest reports a hypervisor and a virtual or emulated machine model. A
# host with virtualization turned on also reports a hypervisor, so both are
# checked; the -ThrowawayVm switch is the operator's own confirmation.
if (-not $system.HypervisorPresent -or $system.Model -notmatch 'Virtual|KVM|QEMU|HVM|Standard PC') {
  throw "This does not look like a virtual machine (model '$($system.Model)'). Refusing."
}
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run from an elevated PowerShell.'
}

Add-Type -Namespace PalisadeSpike -Name Native -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)]
public static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool CloseHandle(IntPtr handle);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool DebugActiveProcess(uint pid);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool DebugActiveProcessStop(uint pid);
'@

$PROCESS_TERMINATE = 0x0001
$PROCESS_CREATE_THREAD = 0x0002
$PROCESS_VM_OPERATION = 0x0008
$PROCESS_VM_WRITE = 0x0020

function Get-AgentPid {
  $svc = Get-CimInstance Win32_Service -Filter "Name='$Service'"
  if (-not $svc -or $svc.ProcessId -eq 0) { throw "$Service is not running." }
  [uint32]$svc.ProcessId
}

$results = [System.Collections.Generic.List[object]]::new()
function Record([string]$attempt, [bool]$succeeded, [string]$detail) {
  $wanted = $Expect -eq 'Unprotected'
  $results.Add([ordered]@{
      attempt   = $attempt
      succeeded = $succeeded
      expected  = $wanted
      pass      = ($succeeded -eq $wanted)
      detail    = $detail
    })
}

function Try-Open([string]$attempt, [uint32]$access) {
  $agentPid = Get-AgentPid
  $handle = [PalisadeSpike.Native]::OpenProcess($access, $false, $agentPid)
  $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
  if ($handle -ne [IntPtr]::Zero) {
    [void][PalisadeSpike.Native]::CloseHandle($handle)
    Record $attempt $true 'handle granted'
  } else {
    Record $attempt $false "error $err"
  }
}

# Protection level as the service control manager reports it.
$qprotection = (& sc.exe qprotection $Service) -join ' '
$reported = if ($qprotection -match 'ANTIMALWARE_LIGHT') { 'ANTIMALWARE_LIGHT' } elseif ($qprotection -match 'NONE') { 'NONE' } else { 'UNKNOWN' }

# Non-destructive attempts first: open the process for each right; nothing is done with the handle.
Try-Open 'OpenProcess(PROCESS_TERMINATE)' $PROCESS_TERMINATE
Try-Open 'OpenProcess(PROCESS_VM_WRITE|PROCESS_VM_OPERATION)' ($PROCESS_VM_WRITE -bor $PROCESS_VM_OPERATION)
Try-Open 'OpenProcess(PROCESS_CREATE_THREAD)' $PROCESS_CREATE_THREAD

# Debugger attach, detached again at once without killing the process.
$agentPid = Get-AgentPid
if ([PalisadeSpike.Native]::DebugActiveProcess($agentPid)) {
  [void][PalisadeSpike.Native]::DebugActiveProcessStop($agentPid)
  Record 'DebugActiveProcess' $true 'attached and detached'
} else {
  Record 'DebugActiveProcess' $false "error $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
}

# Configuration change through the service control manager, restored if it worked.
$cfg = & sc.exe config $Service start= demand 2>&1
$cfgOk = $LASTEXITCODE -eq 0
if ($cfgOk) { & sc.exe config $Service start= auto | Out-Null }
Record 'sc config start= demand' $cfgOk ($cfg -join ' ')

# Destructive attempts last: these stop an unprotected agent.
$kill = & taskkill.exe /f /pid (Get-AgentPid) 2>&1
Record 'taskkill /f' ($LASTEXITCODE -eq 0) ($kill -join ' ')
if ($Expect -eq 'Protected') {
  $stop = & sc.exe stop $Service 2>&1
  Record 'sc stop' ($LASTEXITCODE -eq 0) ($stop -join ' ')
}

# Start-up time: from a start request until RUNNING, when the control was
# stopped above. The service's recovery actions may already be restarting
# it; then no time is recorded.
$startup = $null
$svc = Get-Service $Service
try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(5)) } catch { }
$svc.Refresh()
if ($svc.Status -eq 'Stopped') {
  $watch = [Diagnostics.Stopwatch]::StartNew()
  Start-Service $Service
  $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
  $startup = $watch.Elapsed.TotalMilliseconds
}

$failed = @($results | Where-Object { -not $_.pass })
$report = [ordered]@{
  expect              = $Expect
  reported_protection = $reported
  protection_matches  = (($Expect -eq 'Protected') -eq ($reported -eq 'ANTIMALWARE_LIGHT'))
  os                  = [Environment]::OSVersion.VersionString
  architecture        = $env:PROCESSOR_ARCHITECTURE
  startup_ms          = $startup
  attempts            = $results
}
New-Item -ItemType Directory -Force -Path (Split-Path $Out) | Out-Null
$report | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 $Out
$report | ConvertTo-Json -Depth 4
if ($failed.Count -gt 0 -or -not $report.protection_matches) {
  Write-Host "FAIL: $($failed.Count) attempt(s) did not match -Expect $Expect, or the reported protection differs."
  exit 1
}
Write-Host "PASS: every attempt matched -Expect $Expect."
exit 0
