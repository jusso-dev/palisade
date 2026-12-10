<#
.SYNOPSIS
  Prepares a THROWAWAY Windows VM for the PPL spike (#221, ADR 0021).

.DESCRIPTION
  Turns on test signing, creates a test code-signing certificate, trusts it
  on this machine only, exports it, and prints the values the ELAM
  certificate-info generator needs.

  Never run this on a CI runner, a workstation or any machine you keep:
  test signing lets any test-signed driver load. It refuses to run unless
  -ThrowawayVm is given and the machine reports itself as a virtual machine.
  Secure Boot must be off in the VM's firmware first.

.EXAMPLE
  .\prepare-vm.ps1 -ThrowawayVm -OutDir C:\ppl-spike
#>
[CmdletBinding()]
param(
  [switch]$ThrowawayVm,
  [string]$OutDir = 'C:\ppl-spike',
  [string]$Subject = 'CN=Palisade PPL spike test signer'
)
$ErrorActionPreference = 'Stop'

if (-not $ThrowawayVm) {
  throw 'Refusing to run without -ThrowawayVm. Test signing belongs on a disposable VM only.'
}
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run from an elevated PowerShell.'
}
$system = Get-CimInstance Win32_ComputerSystem
# A guest reports a hypervisor and a virtual or emulated machine model. A
# host with virtualization turned on also reports a hypervisor, so both are
# checked; the -ThrowawayVm switch is the operator's own confirmation.
if (-not $system.HypervisorPresent -or $system.Model -notmatch 'Virtual|KVM|QEMU|HVM|Standard PC') {
  throw "This does not look like a virtual machine (model '$($system.Model)'). Refusing."
}
try {
  if (Confirm-SecureBootUEFI) { throw 'Secure Boot is on. Turn it off in the VM firmware first.' }
} catch [System.PlatformNotSupportedException] {
  # Legacy BIOS VM: no Secure Boot to turn off.
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# 1. Test signing (takes effect after a reboot).
& bcdedit.exe /set testsigning on
if ($LASTEXITCODE -ne 0) { throw "bcdedit failed ($LASTEXITCODE)" }

# 2. A code-signing certificate for the agent binaries and the ELAM driver.
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject `
  -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 `
  -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddDays(30)
$cer = Join-Path $OutDir 'test-signer.cer'
Export-Certificate -Cert $cert -FilePath $cer | Out-Null

# 3. Trust it on this VM only.
foreach ($store in 'Root', 'TrustedPublisher') {
  Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
}

# 4. What the generator and the signing steps need.
$info = [ordered]@{
  thumbprint  = $cert.Thumbprint
  subject     = $cert.Subject
  certificate = $cer
  next        = @(
    "python3 -I elam-cert-info.py $cer -o palisade-elam.rc",
    "signtool sign /sha1 $($cert.Thumbprint) /fd sha256 /ph /tr <timestamp-url> /td sha256 <agent binaries and palisade-elam.sys>",
    'Reboot, then follow README.md step 5.'
  )
}
$info | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $OutDir 'prepare-vm.json')
$info | ConvertTo-Json
Write-Host "certutil's verbose dump shows the certificate's TBS hash to compare with the generator:"
& certutil.exe -v $cer | Select-String -Pattern 'Cert Hash|Signature Hash|Algorithm'
Write-Host 'Reboot the VM for test signing to take effect.'
