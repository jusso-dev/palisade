//! Windows built-in hypervisor backend driven via its PowerShell management module (#26).
//!
//! Security and isolation defaults:
//! - Attaches each VM to a private/internal virtual switch (`PalisadeIsolatedSwitch`) with
//!   internet egress blocked by default.
//! - Uses differencing VHDX overlays (`New-VHD -Differencing -ParentPath ...`) so base
//!   images remain read-only across parallel runs.
//! - Uses PowerShell Direct (`Invoke-Command -VMName ...`) or OpenSSH over the private
//!   switch; never mounts host shared folders into the guest.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::backend::{
    ExecOutput, ExecRequest, VmArch, VmBackend, VmHandle, VmSpec, find_executable,
};
use crate::error::{Result, VmError};
use crate::os_ids::{HYPERV_MODULE, HYPERV_OPTIONAL_FEATURE};

/// Configuration for [`HyperVBackend`].
#[derive(Debug, Clone)]
pub struct HyperVConfig {
    /// PowerShell executable (`powershell.exe` or `pwsh`).
    pub powershell_bin: String,
    /// Name of the isolated host-only/private virtual switch (egress blocked).
    pub switch_name: String,
}

impl Default for HyperVConfig {
    fn default() -> Self {
        Self {
            powershell_bin: if cfg!(windows) {
                "powershell.exe".to_owned()
            } else {
                "pwsh".to_owned()
            },
            switch_name: "PalisadeIsolatedSwitch".to_owned(),
        }
    }
}

/// Windows built-in hypervisor backend driven through PowerShell cmdlets.
#[derive(Debug, Clone, Default)]
pub struct HyperVBackend {
    config: HyperVConfig,
}

impl HyperVBackend {
    /// Creates a [`HyperVBackend`] with default switch and shell settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`HyperVBackend`] with custom configuration.
    #[must_use]
    pub fn with_config(config: HyperVConfig) -> Self {
        Self { config }
    }

    /// Builds the PowerShell script that creates a differencing VHDX and isolated Gen-2 VM.
    #[must_use]
    pub fn build_create_script(&self, spec: &VmSpec, overlay_vhdx: &Path) -> String {
        let vm_name = ps_single_quote(&spec.name);
        let base_disk = ps_single_quote(&spec.base_disk.display().to_string());
        let diff_disk = ps_single_quote(&overlay_vhdx.display().to_string());
        let switch_name = ps_single_quote(&self.config.switch_name);
        let mem_bytes = u64::from(spec.memory_mib) * 1024 * 1024;
        let secure_boot = if spec.secure_boot { "On" } else { "Off" };

        format!(
            "$ErrorActionPreference = 'Stop'\n\
             Import-Module {HYPERV_MODULE}\n\
             if (-not (Get-VMSwitch -Name {switch_name} -ErrorAction SilentlyContinue)) {{\n\
               New-VMSwitch -Name {switch_name} -SwitchType Internal | Out-Null\n\
             }}\n\
             New-VHD -Path {diff_disk} -ParentPath {base_disk} -Differencing | Out-Null\n\
             New-VM -Name {vm_name} -Generation 2 -MemoryStartupBytes {mem_bytes} -VHDPath {diff_disk} -SwitchName {switch_name} | Out-Null\n\
             Set-VMProcessor -VMName {vm_name} -Count {vcpus}\n\
             Set-VMFirmware -VMName {vm_name} -EnableSecureBoot {secure_boot}\n\
             Set-VM -VMName {vm_name} -AutomaticCheckpointsEnabled $false\n",
            vcpus = spec.vcpus,
        )
    }

    fn run_ps(&self, script: &str, operation: &str) -> Result<ExecOutput> {
        let output = Command::new(&self.config.powershell_bin)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ])
            .output()
            .map_err(|e| {
                VmError::tool_missing(
                    &self.config.powershell_bin,
                    format!(
                        "Enable the Windows hypervisor feature (`Enable-WindowsOptionalFeature -Online -FeatureName {HYPERV_OPTIONAL_FEATURE} -All`) and ensure PowerShell is on PATH: {e}"
                    ),
                )
            })?;
        let res = ExecOutput {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        };
        if res.exit_code != 0 {
            return Err(VmError::backend(
                self.name(),
                operation,
                format!("exit {}: {}", res.exit_code, res.stderr.trim()),
            ));
        }
        Ok(res)
    }
}

impl VmBackend for HyperVBackend {
    fn name(&self) -> &'static str {
        "hyper-v"
    }

    fn check_prerequisites(&self, _arch: VmArch) -> Result<()> {
        if !cfg!(windows) {
            return Err(VmError::tool_missing(
                HYPERV_MODULE,
                "The Windows built-in hypervisor backend only runs on Windows hosts. On Linux use `--backend qemu-kvm`; on ARM64 desktop OS hosts use `--backend virtualization`; for offline tests use `--backend mock`.",
            ));
        }
        if find_executable(&self.config.powershell_bin).is_none() {
            return Err(VmError::tool_missing(
                &self.config.powershell_bin,
                "Install PowerShell and enable the Windows hypervisor management module (`Get-Command New-VM`).",
            ));
        }
        let _ = self.run_ps(
            &format!("Import-Module {HYPERV_MODULE}; Get-Command New-VM | Out-Null"),
            "check_prerequisites",
        )?;
        Ok(())
    }

    fn create(&self, spec: &VmSpec) -> Result<VmHandle> {
        self.check_prerequisites(spec.arch)?;
        if !spec.base_disk.exists() {
            return Err(VmError::InvalidInput(format!(
                "base VHDX disk does not exist: {}",
                spec.base_disk.display()
            )));
        }
        fs::create_dir_all(&spec.work_dir).map_err(|e| {
            VmError::io(
                format!("creating VM work dir {}", spec.work_dir.display()),
                e,
            )
        })?;
        let overlay_vhdx = spec.work_dir.join(format!("{}.vhdx", spec.name));
        let script = self.build_create_script(spec, &overlay_vhdx);
        let _ = self.run_ps(&script, "create")?;

        Ok(VmHandle {
            id: spec.name.clone(),
            os: spec.os.clone(),
            arch: spec.arch,
            overlay_disk: overlay_vhdx,
            work_dir: spec.work_dir.clone(),
            transport_port: spec.host_port,
            transport: spec.transport,
            slow_emulation: false,
        })
    }

    fn start(&self, vm: &VmHandle) -> Result<()> {
        let name = ps_single_quote(&vm.id);
        let _ = self.run_ps(
            &format!("Import-Module {HYPERV_MODULE}; Start-VM -Name {name}"),
            "start",
        )?;
        Ok(())
    }

    fn stop(&self, vm: &VmHandle) -> Result<()> {
        let name = ps_single_quote(&vm.id);
        let _ = self.run_ps(
            &format!("Import-Module {HYPERV_MODULE}; Stop-VM -Name {name} -Force -TurnOff"),
            "stop",
        )?;
        Ok(())
    }

    fn snapshot(&self, vm: &VmHandle, name: &str) -> Result<()> {
        let vm_name = ps_single_quote(&vm.id);
        let snap = ps_single_quote(name);
        let _ = self.run_ps(
            &format!(
                "Import-Module {HYPERV_MODULE}; Checkpoint-VM -Name {vm_name} -SnapshotName {snap}"
            ),
            "snapshot",
        )?;
        Ok(())
    }

    fn revert(&self, vm: &VmHandle, name: &str) -> Result<()> {
        let vm_name = ps_single_quote(&vm.id);
        let snap = ps_single_quote(name);
        let _ = self.run_ps(
            &format!(
                "Import-Module {HYPERV_MODULE}; Restore-VMSnapshot -VMName {vm_name} -Name {snap} -Confirm:$false"
            ),
            "revert",
        )?;
        Ok(())
    }

    fn exec(&self, vm: &VmHandle, request: &ExecRequest) -> Result<ExecOutput> {
        let vm_name = ps_single_quote(&vm.id);
        let cmd = ps_single_quote(&request.command);
        let args_joined = request
            .args
            .iter()
            .map(|a| ps_single_quote(a))
            .collect::<Vec<_>>()
            .join(", ");
        let script = format!(
            "Import-Module {HYPERV_MODULE}\n\
             Invoke-Command -VMName {vm_name} -ScriptBlock {{ param($c, $a) & $c @a; exit $LASTEXITCODE }} -ArgumentList {cmd}, @({args_joined})"
        );
        self.run_ps(&script, "exec")
    }

    fn copy_in(&self, vm: &VmHandle, host_path: &Path, guest_path: &str) -> Result<()> {
        if !host_path.exists() {
            return Err(VmError::InvalidInput(format!(
                "host file does not exist: {}",
                host_path.display()
            )));
        }
        let vm_name = ps_single_quote(&vm.id);
        let src = ps_single_quote(&host_path.display().to_string());
        let dst = ps_single_quote(guest_path);
        let _ = self.run_ps(
            &format!(
                "Import-Module {HYPERV_MODULE}; Copy-VMFile -Name {vm_name} -SourcePath {src} -DestinationPath {dst} -CreateFullPath -FileSource Host"
            ),
            "copy_in",
        )?;
        Ok(())
    }

    fn copy_out(&self, vm: &VmHandle, guest_path: &str, host_path: &Path) -> Result<()> {
        if let Some(parent) = host_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| VmError::io(format!("creating {}", parent.display()), e))?;
        }
        let vm_name = ps_single_quote(&vm.id);
        let src = ps_single_quote(guest_path);
        let out = self.run_ps(
            &format!(
                "Import-Module {HYPERV_MODULE}; Invoke-Command -VMName {vm_name} -ScriptBlock {{ param($p) [Convert]::ToBase64String([IO.File]::ReadAllBytes($p)) }} -ArgumentList {src}"
            ),
            "copy_out",
        )?;
        let raw = out.stdout.trim();
        fs::write(host_path, raw.as_bytes())
            .map_err(|e| VmError::io(format!("writing {}", host_path.display()), e))?;
        Ok(())
    }

    fn destroy(&self, vm: &VmHandle) -> Result<()> {
        let vm_name = ps_single_quote(&vm.id);
        let _ = self.run_ps(
            &format!(
                "Import-Module {HYPERV_MODULE}; Stop-VM -Name {vm_name} -Force -TurnOff -ErrorAction SilentlyContinue; Remove-VM -Name {vm_name} -Force -ErrorAction SilentlyContinue"
            ),
            "destroy",
        );
        if vm.overlay_disk.exists() {
            fs::remove_file(&vm.overlay_disk).map_err(|e| {
                VmError::io(
                    format!("removing differencing disk {}", vm.overlay_disk.display()),
                    e,
                )
            })?;
        }
        Ok(())
    }
}

/// Quotes a literal string safely for PowerShell single-quoted strings.
fn ps_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}
