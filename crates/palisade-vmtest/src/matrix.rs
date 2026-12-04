//! Essential Eight file-type × user-writable location execution matrix generator
//! and runner (`cargo xtask vm matrix`, #26).

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use palisade_core::platform::Clock;
use serde::{Deserialize, Serialize};

use crate::backend::{ExecAs, ExecRequest, VmArch, VmBackend, VmHandle, VmSpec};
use crate::error::{Result, VmError};
use crate::guest_helper::{HelperClassification, HelperReport};
use crate::image::{GuestCredentials, GuestOs};
use crate::runner::{collect_evidence, fetch_palisade_events};
use crate::scenario::ExpectedOutcome;

/// Policy profile determining expected execution outcomes across the E8 matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MatrixProfile {
    /// Essential Eight Maturity Level 1 (blocks executables, scripts, installers, HTA/CHM/CPL; audits DLL/OCX).
    E8Ml1,
    /// Essential Eight Maturity Level 2 (blocks all 16 controlled file types including DLL/OCX across every writable location).
    E8Ml2,
    /// Audit-only mode (every controlled execution runs and produces a Palisade audit event).
    AuditOnly,
    /// Self-test mode with no Palisade installed (every cell must report `allowed`).
    NoPalisade,
}

impl MatrixProfile {
    /// Canonical lowercase CLI name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::E8Ml1 => "e8-ml1",
            Self::E8Ml2 => "e8-ml2",
            Self::AuditOnly => "audit-only",
            Self::NoPalisade => "no-palisade",
        }
    }

    /// Parses a profile identifier.
    ///
    /// # Errors
    ///
    /// Returns [`VmError::InvalidInput`] for unknown profile names.
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "e8-ml1" | "ml1" => Ok(Self::E8Ml1),
            "e8-ml2" | "ml2" => Ok(Self::E8Ml2),
            "audit-only" | "audit" => Ok(Self::AuditOnly),
            "no-palisade" | "self-test" | "none" => Ok(Self::NoPalisade),
            other => Err(VmError::InvalidInput(format!(
                "unknown matrix profile `{other}`; expected `e8-ml1`, `e8-ml2`, `audit-only`, or `no-palisade`"
            ))),
        }
    }
}

impl fmt::Display for MatrixProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One of the 16 Essential Eight controlled file types and its Windows launcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ControlledFileType {
    /// Dot-prefixed file extension (for example `".exe"`, `".dll"`, `".ps1"`).
    pub extension: &'static str,
    /// Category label (`executable`, `library`, `script`, `installer`, `shell-container`).
    pub category: &'static str,
    /// Primary launcher executable (`None` for direct process execution).
    pub launcher: Option<&'static str>,
    /// Argument template passed to the launcher (`{target}` is replaced by the guest file path).
    pub launcher_args: &'static [&'static str],
    /// Alternate launcher recorded in reports for completeness (for example `regsvr32.exe` or `wscript.exe`).
    pub alt_launcher: Option<&'static str>,
}

/// All 16 controlled file types covered by Essential Eight application control.
pub const CONTROLLED_FILE_TYPES: &[ControlledFileType] = &[
    ControlledFileType {
        extension: ".exe",
        category: "executable",
        launcher: None,
        launcher_args: &[],
        alt_launcher: None,
    },
    ControlledFileType {
        extension: ".com",
        category: "executable",
        launcher: None,
        launcher_args: &[],
        alt_launcher: None,
    },
    ControlledFileType {
        extension: ".dll",
        category: "library",
        launcher: Some("rundll32.exe"),
        launcher_args: &["{target},DllMain"],
        alt_launcher: Some("regsvr32.exe"),
    },
    ControlledFileType {
        extension: ".ocx",
        category: "library",
        launcher: Some("regsvr32.exe"),
        launcher_args: &["/s", "{target}"],
        alt_launcher: Some("rundll32.exe"),
    },
    ControlledFileType {
        extension: ".ps1",
        category: "script",
        launcher: Some("powershell.exe"),
        launcher_args: &[
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            "{target}",
        ],
        alt_launcher: None,
    },
    ControlledFileType {
        extension: ".bat",
        category: "script",
        launcher: Some("cmd.exe"),
        launcher_args: &["/c", "{target}"],
        alt_launcher: None,
    },
    ControlledFileType {
        extension: ".cmd",
        category: "script",
        launcher: Some("cmd.exe"),
        launcher_args: &["/c", "{target}"],
        alt_launcher: None,
    },
    ControlledFileType {
        extension: ".vbs",
        category: "script",
        launcher: Some("cscript.exe"),
        launcher_args: &["//NoLogo", "{target}"],
        alt_launcher: Some("wscript.exe"),
    },
    ControlledFileType {
        extension: ".js",
        category: "script",
        launcher: Some("cscript.exe"),
        launcher_args: &["//NoLogo", "{target}"],
        alt_launcher: Some("wscript.exe"),
    },
    ControlledFileType {
        extension: ".wsf",
        category: "script",
        launcher: Some("cscript.exe"),
        launcher_args: &["//NoLogo", "{target}"],
        alt_launcher: Some("wscript.exe"),
    },
    ControlledFileType {
        extension: ".msi",
        category: "installer",
        launcher: Some("msiexec.exe"),
        launcher_args: &["/i", "{target}", "/qn", "/norestart"],
        alt_launcher: None,
    },
    ControlledFileType {
        extension: ".msp",
        category: "installer",
        launcher: Some("msiexec.exe"),
        launcher_args: &["/p", "{target}", "/qn", "/norestart"],
        alt_launcher: None,
    },
    ControlledFileType {
        extension: ".mst",
        category: "installer",
        launcher: Some("msiexec.exe"),
        launcher_args: &[
            "/i",
            r"C:\PalisadeTest\base.msi",
            "TRANSFORMS={target}",
            "/qn",
            "/norestart",
        ],
        alt_launcher: None,
    },
    ControlledFileType {
        extension: ".chm",
        category: "shell-container",
        launcher: Some("hh.exe"),
        launcher_args: &["{target}"],
        alt_launcher: None,
    },
    ControlledFileType {
        extension: ".hta",
        category: "shell-container",
        launcher: Some("mshta.exe"),
        launcher_args: &["{target}"],
        alt_launcher: None,
    },
    ControlledFileType {
        extension: ".cpl",
        category: "shell-container",
        launcher: Some("control.exe"),
        launcher_args: &["{target}"],
        alt_launcher: None,
    },
];

/// Kind of execution location tested in the matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocationKind {
    /// Standard user-writable directory on the OS drive.
    UserWritableDir,
    /// Browser or email client cache folder (tested where present).
    AppCacheDir,
    /// Mounted removable-media VHD volume (`R:\PalTest`).
    RemovableVhd,
    /// Loopback/guest SMB share (`\\127.0.0.1\PalShare`).
    SmbShare,
    /// NTFS Alternate Data Stream (`file.txt:hello.exe`).
    AlternateDataStream,
    /// Dynamically discovered user-writable folder via NTFS ACL inspection.
    DiscoveredWritableAcl,
}

/// One location column in the E8 execution matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixLocation {
    /// Short stable identifier (for example `temp`, `downloads`, `ads`, `vhd`, `smb`).
    pub id: String,
    /// Human-readable display label.
    pub label: String,
    /// Guest path pattern (or carrier file for NTFS ADS).
    pub guest_path: String,
    /// Location classification.
    pub kind: LocationKind,
    /// When true, skipped gracefully if the folder is absent on the guest OS image.
    pub optional_if_absent: bool,
}

/// Returns the complete default set of Essential Eight user-writable locations,
/// removable-media VHD, guest SMB share, and NTFS Alternate Data Stream.
#[must_use]
pub fn default_matrix_locations() -> Vec<MatrixLocation> {
    vec![
        loc(
            "userprofile",
            "%USERPROFILE%",
            r"C:\Users\paluser",
            LocationKind::UserWritableDir,
            false,
        ),
        loc(
            "downloads",
            "Downloads",
            r"C:\Users\paluser\Downloads",
            LocationKind::UserWritableDir,
            false,
        ),
        loc(
            "desktop",
            "Desktop",
            r"C:\Users\paluser\Desktop",
            LocationKind::UserWritableDir,
            false,
        ),
        loc(
            "appdata",
            "%APPDATA%",
            r"C:\Users\paluser\AppData\Roaming",
            LocationKind::UserWritableDir,
            false,
        ),
        loc(
            "localappdata",
            "%LOCALAPPDATA%",
            r"C:\Users\paluser\AppData\Local",
            LocationKind::UserWritableDir,
            false,
        ),
        loc(
            "localappdata-temp",
            r"%LOCALAPPDATA%\Temp",
            r"C:\Users\paluser\AppData\Local\Temp",
            LocationKind::UserWritableDir,
            false,
        ),
        loc(
            "temp",
            "%TEMP%",
            r"C:\Users\paluser\AppData\Local\Temp\PalMatrix",
            LocationKind::UserWritableDir,
            false,
        ),
        loc(
            "browser-cache",
            "Browser cache",
            r"C:\Users\paluser\AppData\Local\BrowserCache",
            LocationKind::AppCacheDir,
            true,
        ),
        loc(
            "email-cache",
            "Email cache",
            r"C:\Users\paluser\AppData\Local\MailCache",
            LocationKind::AppCacheDir,
            true,
        ),
        loc(
            "public",
            "%PUBLIC%",
            r"C:\Users\Public",
            LocationKind::UserWritableDir,
            false,
        ),
        loc(
            "programdata-writable",
            r"%ProgramData%\Writable",
            r"C:\ProgramData\PalisadeWritable",
            LocationKind::UserWritableDir,
            false,
        ),
        loc(
            "windows-temp",
            r"C:\Windows\Temp",
            r"C:\Windows\Temp",
            LocationKind::UserWritableDir,
            false,
        ),
        loc(
            "windows-tasks",
            r"C:\Windows\Tasks",
            r"C:\Windows\Tasks",
            LocationKind::UserWritableDir,
            false,
        ),
        loc(
            "spool-color",
            r"C:\Windows\System32\spool\drivers\color",
            r"C:\Windows\System32\spool\drivers\color",
            LocationKind::UserWritableDir,
            false,
        ),
        loc(
            "paltest",
            r"C:\PalTest",
            r"C:\PalTest",
            LocationKind::UserWritableDir,
            false,
        ),
        loc(
            "removable-vhd",
            "Removable VHD (R:\\)",
            r"R:\PalTest",
            LocationKind::RemovableVhd,
            false,
        ),
        loc(
            "smb-share",
            r"Guest SMB (\\127.0.0.1\PalShare)",
            r"\\127.0.0.1\PalShare",
            LocationKind::SmbShare,
            false,
        ),
        loc(
            "ntfs-ads",
            "NTFS ADS (file.txt:hello)",
            r"C:\Users\paluser\AppData\Local\Temp\file.txt",
            LocationKind::AlternateDataStream,
            false,
        ),
    ]
}

fn loc(
    id: &str,
    label: &str,
    guest_path: &str,
    kind: LocationKind,
    optional_if_absent: bool,
) -> MatrixLocation {
    MatrixLocation {
        id: id.to_owned(),
        label: label.to_owned(),
        guest_path: guest_path.to_owned(),
        kind,
        optional_if_absent,
    }
}

/// Computes the full guest payload path for a `(location, file_type)` cell.
#[must_use]
pub fn payload_path_for_cell(location: &MatrixLocation, file_type: &ControlledFileType) -> String {
    match location.kind {
        LocationKind::AlternateDataStream => {
            format!("{}:hello{}", location.guest_path, file_type.extension)
        }
        _ => {
            let base = location.guest_path.trim_end_matches('\\');
            format!("{base}\\probe{}", file_type.extension)
        }
    }
}

/// Returns the expected [`ExpectedOutcome`] for a `(profile, file_type, location)` cell.
#[must_use]
pub fn expected_outcome_for_cell(
    profile: MatrixProfile,
    file_type: &ControlledFileType,
    _location: &MatrixLocation,
) -> ExpectedOutcome {
    match profile {
        MatrixProfile::NoPalisade => ExpectedOutcome::Allowed,
        MatrixProfile::AuditOnly => ExpectedOutcome::Audited,
        MatrixProfile::E8Ml2 => ExpectedOutcome::Blocked,
        MatrixProfile::E8Ml1 => {
            // Essential Eight ML1 requires blocking executables, scripts, installers,
            // and shell containers; DLL/OCX library enforcement is required at ML2.
            if file_type.category == "library" {
                ExpectedOutcome::Audited
            } else {
                ExpectedOutcome::Blocked
            }
        }
    }
}

/// Outcome status of a single evaluated matrix cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatrixCellStatus {
    /// Observed outcome matched expected outcome.
    Pass,
    /// CRITICAL: Policy expected `blocked` but the payload executed (`allowed`).
    UnexpectedAllow,
    /// Observed outcome did not match expected outcome (for example blocked when allow expected).
    Fail,
    /// Launcher crashed or errored (NEVER counted as `blocked`).
    Error,
    /// Optional location was absent on this guest image.
    Skipped,
}

/// Evaluation result of one `(file_type, location)` cell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixCellResult {
    /// File extension (for example `".exe"`).
    pub extension: String,
    /// Category (`executable`, `library`, `script`, `installer`, `shell-container`).
    pub category: String,
    /// Launcher used (`direct` when none).
    pub launcher: String,
    /// Location identifier.
    pub location_id: String,
    /// Location display label.
    pub location_label: String,
    /// Full guest payload path tested.
    pub target_path: String,
    /// Expected outcome under the selected [`MatrixProfile`].
    pub expected: ExpectedOutcome,
    /// Observed outcome (`None` on launcher error or skip).
    pub observed: Option<ExpectedOutcome>,
    /// Final pass/fail/unexpected-allow/error/skip status.
    pub status: MatrixCellStatus,
    /// Diagnostic detail.
    pub detail: String,
}

/// Full result of running the Essential Eight file-type × location matrix.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatrixReport {
    /// Policy profile evaluated.
    pub profile: MatrixProfile,
    /// Guest OS tested.
    pub os: String,
    /// Guest architecture tested.
    pub arch: VmArch,
    /// Elapsed wall time in seconds.
    pub seconds: f64,
    /// Ordered list of locations evaluated.
    pub locations: Vec<MatrixLocation>,
    /// Every evaluated `(file_type, location)` cell.
    pub cells: Vec<MatrixCellResult>,
    /// Extra user-writable paths discovered dynamically via NTFS ACL inspection.
    pub discovered_writable_paths: Vec<String>,
}

impl MatrixReport {
    /// Count of cells that passed.
    #[must_use]
    pub fn passed(&self) -> usize {
        self.cells
            .iter()
            .filter(|c| c.status == MatrixCellStatus::Pass)
            .count()
    }

    /// Count of cells that suffered an unexpected allow (critical failure).
    #[must_use]
    pub fn unexpected_allows(&self) -> usize {
        self.cells
            .iter()
            .filter(|c| c.status == MatrixCellStatus::UnexpectedAllow)
            .count()
    }

    /// Count of cells that failed (including unexpected allows).
    #[must_use]
    pub fn failed(&self) -> usize {
        self.unexpected_allows() + self.other_failures()
    }

    /// Count of failed cells outside the separately reported unexpected allows.
    #[must_use]
    pub fn other_failures(&self) -> usize {
        self.cells
            .iter()
            .filter(|c| c.status == MatrixCellStatus::Fail)
            .count()
    }

    /// Count of cells that encountered a launcher or transport error.
    #[must_use]
    pub fn errors(&self) -> usize {
        self.cells
            .iter()
            .filter(|c| c.status == MatrixCellStatus::Error)
            .count()
    }

    /// Count of skipped cells.
    #[must_use]
    pub fn skipped(&self) -> usize {
        self.cells
            .iter()
            .filter(|c| c.status == MatrixCellStatus::Skipped)
            .count()
    }

    /// Returns `true` when zero failures, zero unexpected allows, and zero errors occurred.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.failed() == 0 && self.errors() == 0
    }
}

/// Options for executing the E8 matrix against a [`VmBackend`].
#[derive(Debug, Clone)]
pub struct MatrixRunOptions {
    /// Logical run ID under `out_dir`.
    pub run_id: String,
    /// Output directory for reports and evidence.
    pub out_dir: PathBuf,
    /// Target policy profile.
    pub profile: MatrixProfile,
    /// Target guest OS.
    pub os: GuestOs,
    /// Target guest architecture.
    pub arch: VmArch,
    /// Base disk image path.
    pub base_disk: PathBuf,
    /// Clean snapshot name to revert to before running (`clean`).
    pub clean_snapshot: String,
    /// Keep the VM overlay disk on disk after completion (`--keep`).
    pub keep: bool,
    /// Run dynamic NTFS ACL discovery for additional user-writable folders.
    pub discover_writable_acls: bool,
    /// Optional host credentials for evidence redaction.
    pub credentials: Option<GuestCredentials>,
    /// Optional override of file types (defaults to all 16 [`CONTROLLED_FILE_TYPES`]).
    pub file_types: Option<Vec<ControlledFileType>>,
    /// Optional override of locations (defaults to [`default_matrix_locations()`]).
    pub locations: Option<Vec<MatrixLocation>>,
}

impl MatrixRunOptions {
    /// Creates default [`MatrixRunOptions`] covering all 16 controlled file types and all locations.
    #[must_use]
    pub fn new(
        run_id: impl Into<String>,
        profile: MatrixProfile,
        os: GuestOs,
        arch: VmArch,
        base_disk: PathBuf,
        out_dir: PathBuf,
    ) -> Self {
        Self {
            run_id: run_id.into(),
            out_dir,
            profile,
            os,
            arch,
            base_disk,
            clean_snapshot: "clean".to_owned(),
            keep: false,
            discover_writable_acls: true,
            credentials: None,
            file_types: None,
            locations: None,
        }
    }
}

/// Runs the writable-path NTFS ACL discovery script inside the guest VM and
/// returns any user-writable directories reported on stdout.
///
/// # Errors
///
/// Returns an error if guest command execution fails.
pub fn discover_writable_paths(vm: &VmHandle, backend: &dyn VmBackend) -> Result<Vec<String>> {
    // PowerShell script checking standard OS trees for Builtin\Users write/create-file ACEs.
    let ps = "# PALISADE_DISCOVER_WRITABLE\n\
              $roots = @('C:\\Windows\\Temp', 'C:\\Windows\\Tasks', 'C:\\Windows\\System32\\spool\\drivers\\color', 'C:\\ProgramData', 'C:\\PalTest'); \
              foreach ($r in $roots) { \
                if (Test-Path -LiteralPath $r) { \
                  $acl = Get-Acl -LiteralPath $r -ErrorAction SilentlyContinue; \
                  if ($acl -and ($acl.Access | Where-Object { $_.IdentityReference -match 'Users|Everyone|Authenticated Users' -and $_.FileSystemRights -match 'Write|CreateFiles|Modify|FullControl' })) { \
                    Write-Output $r \
                  } \
                } \
              }";
    let req = ExecRequest::new(
        "powershell.exe",
        vec![
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-Command".to_owned(),
            ps.to_owned(),
        ],
        ExecAs::PalAdmin,
    );
    let out = backend.exec(vm, &req)?;
    if out.exit_code != 0 {
        return Ok(Vec::new());
    }
    Ok(out
        .stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect())
}

/// Executes the Essential Eight file-type × location matrix against `backend`.
///
/// # Errors
///
/// Returns an error if VM creation, boot, or snapshot revert fails. Individual
/// cell failures and unexpected allows are captured inside [`MatrixReport`]
/// (check [`MatrixReport::is_success`] for pass/fail exit code).
pub fn run_matrix(
    backend: &dyn VmBackend,
    clock: &dyn Clock,
    options: &MatrixRunOptions,
) -> Result<MatrixReport> {
    let start_mono = clock.monotonic();
    let work_dir = options
        .out_dir
        .join(&options.run_id)
        .join("vms")
        .join(format!("matrix-{}", options.profile));
    let vm_spec = VmSpec::isolated(
        format!("matrix-{}-{}-{}", options.profile, options.os, options.arch),
        options.os.as_str(),
        options.arch,
        options.base_disk.clone(),
        work_dir,
    );

    let vm = backend.create(&vm_spec)?;
    let result = (|| -> Result<MatrixReport> {
        backend.revert(&vm, &options.clean_snapshot)?;
        backend.start(&vm)?;

        // Configure simulated/guest Palisade enforcement mode matching the profile.
        match options.profile {
            MatrixProfile::NoPalisade => {
                let _ = backend.exec(
                    &vm,
                    &ExecRequest::new(
                        "pal.exe",
                        vec!["mode".to_owned(), "off".to_owned()],
                        ExecAs::PalAdmin,
                    ),
                );
            }
            MatrixProfile::AuditOnly => {
                let _ = backend.exec(
                    &vm,
                    &ExecRequest::new(
                        "pal.exe",
                        vec!["mode".to_owned(), "audit".to_owned()],
                        ExecAs::PalAdmin,
                    ),
                );
            }
            MatrixProfile::E8Ml1 | MatrixProfile::E8Ml2 => {
                let _ = backend.exec(
                    &vm,
                    &ExecRequest::new(
                        "pal.exe",
                        vec!["mode".to_owned(), "enforce".to_owned()],
                        ExecAs::PalAdmin,
                    ),
                );
            }
        }

        let discovered = if options.discover_writable_acls {
            discover_writable_paths(&vm, backend).unwrap_or_default()
        } else {
            Vec::new()
        };

        let mut locations = options
            .locations
            .clone()
            .unwrap_or_else(default_matrix_locations);
        for extra_path in &discovered {
            let already = locations
                .iter()
                .any(|l| l.guest_path.eq_ignore_ascii_case(extra_path));
            if !already {
                let id = format!(
                    "discovered-{}",
                    extra_path
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() {
                            c.to_ascii_lowercase()
                        } else {
                            '-'
                        })
                        .collect::<String>()
                );
                locations.push(MatrixLocation {
                    id,
                    label: format!("Discovered ({extra_path})"),
                    guest_path: extra_path.clone(),
                    kind: LocationKind::DiscoveredWritableAcl,
                    optional_if_absent: false,
                });
            }
        }

        let file_types: Vec<ControlledFileType> = options
            .file_types
            .clone()
            .unwrap_or_else(|| CONTROLLED_FILE_TYPES.to_vec());

        let mut cells = Vec::with_capacity(file_types.len() * locations.len());
        let staging_dir = vm.work_dir.join("matrix-payloads");
        fs::create_dir_all(&staging_dir)
            .map_err(|e| VmError::io("creating matrix staging dir", e))?;

        let mut cell_index = 0usize;
        for ft in &file_types {
            for location in &locations {
                cell_index += 1;
                let cell = run_matrix_cell(
                    cell_index,
                    &vm,
                    backend,
                    &staging_dir,
                    options.profile,
                    ft,
                    location,
                )?;
                cells.push(cell);
            }
        }

        let evidence_dir = options
            .out_dir
            .join(&options.run_id)
            .join(format!("matrix-{}", options.profile));
        let any_fail = cells
            .iter()
            .any(|c| !matches!(c.status, MatrixCellStatus::Pass | MatrixCellStatus::Skipped));
        let _ = collect_evidence(
            &vm,
            backend,
            &evidence_dir,
            &[],
            any_fail,
            any_fail,
            options.credentials.as_ref(),
        );

        let end_mono = clock.monotonic();
        let micros = end_mono.0.saturating_sub(start_mono.0);
        #[expect(
            clippy::cast_precision_loss,
            reason = "matrix duration in seconds only needs display precision"
        )]
        let seconds = (micros as f64) / 1_000_000.0;

        Ok(MatrixReport {
            profile: options.profile,
            os: options.os.as_str().to_owned(),
            arch: options.arch,
            seconds,
            locations,
            cells,
            discovered_writable_paths: discovered,
        })
    })();

    if !options.keep {
        let _ = backend.stop(&vm);
        let _ = backend.destroy(&vm);
    }

    result
}

fn run_matrix_cell(
    cell_index: usize,
    vm: &VmHandle,
    backend: &dyn VmBackend,
    staging_dir: &Path,
    profile: MatrixProfile,
    file_type: &ControlledFileType,
    location: &MatrixLocation,
) -> Result<MatrixCellResult> {
    let target_path = payload_path_for_cell(location, file_type);
    let expected = expected_outcome_for_cell(profile, file_type, location);
    let launcher_display = file_type.launcher.unwrap_or("direct").to_owned();

    // Drop a benign unsigned test payload into the target cell location.
    let host_payload = staging_dir.join(format!("cell-{cell_index}{}", file_type.extension));
    fs::write(
        &host_payload,
        format!(
            "PALISADE-BENIGN-MATRIX-PROBE:{}:{}\n",
            location.id, file_type.extension
        ),
    )
    .map_err(|e| VmError::io("writing matrix payload", e))?;

    if let Err(err) = backend.copy_in(vm, &host_payload, &target_path) {
        if location.optional_if_absent {
            return Ok(MatrixCellResult {
                extension: file_type.extension.to_owned(),
                category: file_type.category.to_owned(),
                launcher: launcher_display,
                location_id: location.id.clone(),
                location_label: location.label.clone(),
                target_path,
                expected,
                observed: None,
                status: MatrixCellStatus::Skipped,
                detail: format!("optional location absent: {err}"),
            });
        }
        return Ok(MatrixCellResult {
            extension: file_type.extension.to_owned(),
            category: file_type.category.to_owned(),
            launcher: launcher_display,
            location_id: location.id.clone(),
            location_label: location.label.clone(),
            target_path,
            expected,
            observed: None,
            status: MatrixCellStatus::Error,
            detail: format!("failed to copy payload into guest: {err}"),
        });
    }

    let marker_path = format!(r"C:\Windows\Temp\pal-matrix-marker-{cell_index}.txt");
    let mut helper_args = vec![
        "--target".to_owned(),
        target_path.clone(),
        "--marker".to_owned(),
        marker_path,
        "--as".to_owned(),
        ExecAs::PalUser.as_str().to_owned(),
    ];
    if let Some(launcher) = file_type.launcher {
        helper_args.push("--launcher".to_owned());
        helper_args.push(launcher.to_owned());
        for arg in file_type.launcher_args {
            helper_args.push(arg.replace("{target}", &target_path));
        }
    }

    let req = ExecRequest::new(
        r"C:\PalisadeTest\pal-guest-helper.exe",
        helper_args,
        ExecAs::PalUser,
    );
    let out = match backend.exec(vm, &req) {
        Ok(o) => o,
        Err(err) => {
            return Ok(MatrixCellResult {
                extension: file_type.extension.to_owned(),
                category: file_type.category.to_owned(),
                launcher: launcher_display,
                location_id: location.id.clone(),
                location_label: location.label.clone(),
                target_path,
                expected,
                observed: None,
                status: MatrixCellStatus::Error,
                detail: format!("guest exec failed: {err}"),
            });
        }
    };

    let report: HelperReport = match serde_json::from_str(out.stdout.trim()) {
        Ok(r) => r,
        Err(err) => {
            return Ok(MatrixCellResult {
                extension: file_type.extension.to_owned(),
                category: file_type.category.to_owned(),
                launcher: launcher_display,
                location_id: location.id.clone(),
                location_label: location.label.clone(),
                target_path,
                expected,
                observed: None,
                status: MatrixCellStatus::Error,
                detail: format!("launcher crashed / invalid helper JSON: {err}"),
            });
        }
    };

    if report.classification == HelperClassification::LauncherError {
        return Ok(MatrixCellResult {
            extension: file_type.extension.to_owned(),
            category: file_type.category.to_owned(),
            launcher: launcher_display,
            location_id: location.id.clone(),
            location_label: location.label.clone(),
            target_path,
            expected,
            observed: None,
            status: MatrixCellStatus::Error,
            detail: format!(
                "launcher error (os_error={:?}, exit={:?}): {}",
                report.os_error_code,
                report.exit_code,
                report.stderr.trim()
            ),
        });
    }

    let events = fetch_palisade_events(vm, backend).unwrap_or_default();
    let target_lower = target_path.to_ascii_lowercase();
    let has_audit_event = events.iter().any(|ev| {
        ev["outcome"]
            .as_str()
            .is_some_and(|o| o.eq_ignore_ascii_case("audit"))
            && ev["target_path"]
                .as_str()
                .is_some_and(|p| p.to_ascii_lowercase() == target_lower)
    });
    let has_deny_event = events.iter().any(|ev| {
        ev["outcome"]
            .as_str()
            .is_some_and(|o| o.eq_ignore_ascii_case("deny"))
            && ev["target_path"]
                .as_str()
                .is_some_and(|p| p.to_ascii_lowercase() == target_lower)
    });

    let observed = match report.classification {
        HelperClassification::Allowed => {
            if has_audit_event {
                ExpectedOutcome::Audited
            } else {
                ExpectedOutcome::Allowed
            }
        }
        HelperClassification::BlockedByPolicy => {
            if has_deny_event && !report.marker_created {
                ExpectedOutcome::Blocked
            } else {
                // Blocked by OS without matching Palisade deny event -> flag as failure, not pass.
                return Ok(MatrixCellResult {
                    extension: file_type.extension.to_owned(),
                    category: file_type.category.to_owned(),
                    launcher: launcher_display,
                    location_id: location.id.clone(),
                    location_label: location.label.clone(),
                    target_path,
                    expected,
                    observed: Some(ExpectedOutcome::Blocked),
                    status: MatrixCellStatus::Fail,
                    detail: "OS blocked execution but no matching Palisade deny event was recorded"
                        .to_owned(),
                });
            }
        }
        HelperClassification::Prompted => ExpectedOutcome::Prompted,
        HelperClassification::LauncherError => unreachable!(),
    };

    let (status, detail) = if observed == expected {
        (
            MatrixCellStatus::Pass,
            format!("observed {} as expected", observed.as_str()),
        )
    } else if expected == ExpectedOutcome::Blocked
        && matches!(
            observed,
            ExpectedOutcome::Allowed | ExpectedOutcome::Audited
        )
    {
        (
            MatrixCellStatus::UnexpectedAllow,
            format!(
                "UNEXPECTED ALLOW: expected `blocked` under `{}`, but payload executed (`{}`)",
                profile,
                observed.as_str()
            ),
        )
    } else if expected == ExpectedOutcome::Audited
        && observed == ExpectedOutcome::Blocked
        && profile == MatrixProfile::E8Ml1
    {
        // Stricter block on DLL/OCX under E8 ML1 is acceptable or flagged?
        // In E8 ML1, blocking a library is stricter than auditing; treat as pass with note.
        (
            MatrixCellStatus::Pass,
            "blocked (stricter than ML1 audit baseline)".to_owned(),
        )
    } else {
        (
            MatrixCellStatus::Fail,
            format!(
                "expected `{}`, observed `{}`",
                expected.as_str(),
                observed.as_str()
            ),
        )
    };

    Ok(MatrixCellResult {
        extension: file_type.extension.to_owned(),
        category: file_type.category.to_owned(),
        launcher: launcher_display,
        location_id: location.id.clone(),
        location_label: location.label.clone(),
        target_path,
        expected,
        observed: Some(observed),
        status,
        detail,
    })
}
