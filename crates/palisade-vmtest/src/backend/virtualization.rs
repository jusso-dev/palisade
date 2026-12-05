//! Optional desktop OS virtualization framework backend for ARM64 hosts (#26).
//!
//! Drives an ARM64 desktop OS virtualization CLI helper (`vfkit` by default) to
//! boot Windows 11 ARM64 test VMs with native hardware virtualization, UEFI
//! firmware, host-only networking (egress blocked), and OpenSSH transport with
//! no writable shared folders attached.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::backend::qemu::allocate_loopback_port;
use crate::backend::{
    ExecOutput, ExecRequest, VmArch, VmBackend, VmHandle, VmSpec, find_executable,
};
use crate::error::{Result, VmError};

/// Configuration for [`VirtualizationBackend`].
#[derive(Debug, Clone)]
pub struct VirtualizationConfig {
    /// Virtualization framework CLI binary (defaults to `"vfkit"`).
    pub helper_bin: String,
    /// OpenSSH client binary (`ssh`).
    pub ssh_bin: String,
    /// OpenSSH copy binary (`scp`).
    pub scp_bin: String,
    /// Optional SSH private key used for non-interactive `BatchMode=yes` guest auth.
    pub ssh_identity_file: Option<PathBuf>,
}

impl Default for VirtualizationConfig {
    fn default() -> Self {
        Self {
            helper_bin: "vfkit".to_owned(),
            ssh_bin: "ssh".to_owned(),
            scp_bin: "scp".to_owned(),
            ssh_identity_file: None,
        }
    }
}

/// Optional desktop OS virtualization framework backend on ARM64 hosts.
#[derive(Debug, Clone, Default)]
pub struct VirtualizationBackend {
    config: VirtualizationConfig,
}

impl VirtualizationBackend {
    /// Creates a [`VirtualizationBackend`] with default CLI settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`VirtualizationBackend`] with custom CLI paths.
    #[must_use]
    pub fn with_config(config: VirtualizationConfig) -> Self {
        Self { config }
    }

    /// Per-VM isolated network socket path under `work_dir` so concurrent
    /// `--jobs` VM instances never collide on a shared `/tmp` socket (#26).
    #[must_use]
    pub fn network_socket_for(work_dir: &Path, vm_name: &str) -> PathBuf {
        work_dir.join(format!("{vm_name}-net.sock"))
    }

    /// Builds launch arguments for the ARM64 desktop virtualization helper.
    ///
    /// Never emits shared directory (`virtio-fs`) arguments and configures a
    /// per-VM host-only socket network interface without external egress.
    #[must_use]
    pub fn build_launch_args(
        &self,
        spec: &VmSpec,
        clone_disk: &Path,
        efi_vars: &Path,
    ) -> Vec<String> {
        let net_socket = Self::network_socket_for(&spec.work_dir, &spec.name);
        vec![
            "--cpus".to_owned(),
            spec.vcpus.to_string(),
            "--memory".to_owned(),
            spec.memory_mib.to_string(),
            "--bootloader".to_owned(),
            format!("efi,variable-store={},create", efi_vars.display()),
            "--device".to_owned(),
            format!("virtio-blk,path={}", clone_disk.display()),
            "--device".to_owned(),
            format!("virtio-net,unixSocketPath={}", net_socket.display()),
            "--device".to_owned(),
            "virtio-rng".to_owned(),
        ]
    }

    fn resolved_identity_file(&self, vm: &VmHandle) -> Option<PathBuf> {
        if let Some(ref key) = self.config.ssh_identity_file {
            return Some(key.clone());
        }
        let local_key = vm.work_dir.join("id_ed25519");
        local_key.is_file().then_some(local_key)
    }

    fn ssh_common_args(&self, vm: &VmHandle) -> Vec<String> {
        let mut args = vec![
            "-o".to_owned(),
            "BatchMode=yes".to_owned(),
            "-o".to_owned(),
            "StrictHostKeyChecking=no".to_owned(),
            "-o".to_owned(),
            "UserKnownHostsFile=/dev/null".to_owned(),
        ];
        if let Some(key) = self.resolved_identity_file(vm) {
            args.extend([
                "-o".to_owned(),
                "IdentitiesOnly=yes".to_owned(),
                "-i".to_owned(),
                key.display().to_string(),
            ]);
        }
        args
    }
}

impl VmBackend for VirtualizationBackend {
    fn name(&self) -> &'static str {
        "virtualization"
    }

    fn check_prerequisites(&self, arch: VmArch) -> Result<()> {
        if arch != VmArch::Arm64 {
            return Err(VmError::InvalidInput(format!(
                "the desktop OS virtualization backend only supports `arm64` guests (requested `{arch}`); use `--backend qemu-kvm` for `x64`"
            )));
        }
        if find_executable(&self.config.helper_bin).is_none() {
            return Err(VmError::tool_missing(
                &self.config.helper_bin,
                "Install `vfkit` on an ARM64 desktop OS host (for example `brew install vfkit`) or select `--backend qemu-kvm` / `--backend mock`.",
            ));
        }
        Ok(())
    }

    fn create(&self, spec: &VmSpec) -> Result<VmHandle> {
        self.check_prerequisites(spec.arch)?;
        if !spec.base_disk.exists() {
            return Err(VmError::InvalidInput(format!(
                "base disk image does not exist: {}",
                spec.base_disk.display()
            )));
        }
        fs::create_dir_all(&spec.work_dir).map_err(|e| {
            VmError::io(
                format!("creating VM work dir {}", spec.work_dir.display()),
                e,
            )
        })?;
        let clone_disk = spec.work_dir.join(format!("{}.img", spec.name));
        fs::copy(&spec.base_disk, &clone_disk).map_err(|e| {
            VmError::io(
                format!(
                    "cloning base disk {} to {}",
                    spec.base_disk.display(),
                    clone_disk.display()
                ),
                e,
            )
        })?;
        let transport_port = if spec.host_port == 0 {
            allocate_loopback_port()?
        } else {
            spec.host_port
        };
        Ok(VmHandle {
            id: spec.name.clone(),
            os: spec.os.clone(),
            arch: spec.arch,
            overlay_disk: clone_disk,
            work_dir: spec.work_dir.clone(),
            transport_port,
            transport: spec.transport,
            slow_emulation: false,
        })
    }

    fn start(&self, vm: &VmHandle) -> Result<()> {
        let efi_vars = vm.work_dir.join(format!("{}-efi.nvram", vm.id));
        let spec = VmSpec::isolated(
            &vm.id,
            &vm.os,
            vm.arch,
            vm.overlay_disk.clone(),
            vm.work_dir.clone(),
        );
        let args = self.build_launch_args(&spec, &vm.overlay_disk, &efi_vars);
        let child = Command::new(&self.config.helper_bin)
            .args(&args)
            .spawn()
            .map_err(|e| VmError::backend(self.name(), "start", e.to_string()))?;
        let pid_path = vm.work_dir.join(format!("{}.pid", vm.id));
        fs::write(&pid_path, child.id().to_string())
            .map_err(|e| VmError::io(format!("writing {}", pid_path.display()), e))?;
        Ok(())
    }

    fn stop(&self, vm: &VmHandle) -> Result<()> {
        let pid_path = vm.work_dir.join(format!("{}.pid", vm.id));
        if pid_path.exists() {
            if let Ok(pid) = fs::read_to_string(&pid_path) {
                let _ = Command::new("kill").args(["-TERM", pid.trim()]).status();
            }
            let _ = fs::remove_file(&pid_path);
        }
        Ok(())
    }

    fn snapshot(&self, vm: &VmHandle, name: &str) -> Result<()> {
        let snap_path = vm.work_dir.join(format!("{}-snap-{name}.img", vm.id));
        fs::copy(&vm.overlay_disk, &snap_path).map_err(|e| {
            VmError::io(format!("creating snapshot copy {}", snap_path.display()), e)
        })?;
        Ok(())
    }

    fn revert(&self, vm: &VmHandle, name: &str) -> Result<()> {
        let snap_path = vm.work_dir.join(format!("{}-snap-{name}.img", vm.id));
        if !snap_path.exists() {
            return Err(VmError::backend(
                self.name(),
                "revert",
                format!("snapshot `{name}` not found at {}", snap_path.display()),
            ));
        }
        fs::copy(&snap_path, &vm.overlay_disk)
            .map_err(|e| VmError::io(format!("restoring snapshot {}", snap_path.display()), e))?;
        Ok(())
    }

    fn exec(&self, vm: &VmHandle, request: &ExecRequest) -> Result<ExecOutput> {
        let mut remote_cmd = request.command.clone();
        for arg in &request.args {
            remote_cmd.push(' ');
            remote_cmd.push_str(arg);
        }
        let user = match request.run_as {
            crate::backend::ExecAs::PalUser => "paluser",
            crate::backend::ExecAs::PalAdmin | crate::backend::ExecAs::System => "paladmin",
        };
        let mut args = self.ssh_common_args(vm);
        args.extend([
            "-p".to_owned(),
            vm.transport_port.to_string(),
            format!("{user}@127.0.0.1"),
            remote_cmd,
        ]);
        let output = Command::new(&self.config.ssh_bin)
            .args(&args)
            .output()
            .map_err(|e| VmError::backend(self.name(), "exec", e.to_string()))?;
        Ok(ExecOutput {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn copy_in(&self, vm: &VmHandle, host_path: &Path, guest_path: &str) -> Result<()> {
        if !host_path.exists() {
            return Err(VmError::InvalidInput(format!(
                "host file does not exist: {}",
                host_path.display()
            )));
        }
        let mut args = vec!["-O".to_owned()];
        args.extend(self.ssh_common_args(vm));
        args.extend([
            "-P".to_owned(),
            vm.transport_port.to_string(),
            host_path.display().to_string(),
            format!("paladmin@127.0.0.1:{guest_path}"),
        ]);
        let output = Command::new(&self.config.scp_bin)
            .args(&args)
            .output()
            .map_err(|e| VmError::backend(self.name(), "copy_in", e.to_string()))?;
        if !output.status.success() {
            return Err(VmError::backend(
                self.name(),
                "copy_in",
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        Ok(())
    }

    fn copy_out(&self, vm: &VmHandle, guest_path: &str, host_path: &Path) -> Result<()> {
        if let Some(parent) = host_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| VmError::io(format!("creating {}", parent.display()), e))?;
        }
        let mut args = vec!["-O".to_owned()];
        args.extend(self.ssh_common_args(vm));
        args.extend([
            "-P".to_owned(),
            vm.transport_port.to_string(),
            format!("paladmin@127.0.0.1:{guest_path}"),
            host_path.display().to_string(),
        ]);
        let output = Command::new(&self.config.scp_bin)
            .args(&args)
            .output()
            .map_err(|e| VmError::backend(self.name(), "copy_out", e.to_string()))?;
        if !output.status.success() {
            return Err(VmError::backend(
                self.name(),
                "copy_out",
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        Ok(())
    }

    fn destroy(&self, vm: &VmHandle) -> Result<()> {
        let _ = self.stop(vm);
        if vm.overlay_disk.exists() {
            fs::remove_file(&vm.overlay_disk).map_err(|e| {
                VmError::io(
                    format!("removing clone disk {}", vm.overlay_disk.display()),
                    e,
                )
            })?;
        }
        let net_socket = Self::network_socket_for(&vm.work_dir, &vm.id);
        if net_socket.exists() {
            let _ = fs::remove_file(&net_socket);
        }
        let efi_vars = vm.work_dir.join(format!("{}-efi.nvram", vm.id));
        if efi_vars.exists() {
            let _ = fs::remove_file(&efi_vars);
        }
        Ok(())
    }
}
