//! CLI handlers wiring `cargo xtask vm image|test|matrix` to `palisade-vmtest` (#26).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use palisade_vmtest::backend::{
    BackendKind, HyperVBackend, MockEnforcementMode, MockVmBackend, QemuKvmBackend,
    VirtualizationBackend, VmArch, VmBackend,
};
use palisade_vmtest::clock::SystemClock;
use palisade_vmtest::image::{GuestCredentials, GuestOs, ImageBuildConfig, ImageStore};
use palisade_vmtest::matrix::{MatrixProfile, MatrixRunOptions, run_matrix};
use palisade_vmtest::report::{
    write_html_matrix_report, write_matrix_junit_xml, write_matrix_markdown,
    write_scenario_junit_xml, write_scenario_markdown,
};
use palisade_vmtest::runner::{RunOptions, ScenarioStatus, run_scenarios_parallel};
use palisade_vmtest::scenario::{ScenarioSpec, load_scenario_file, load_scenarios_from_dir};

/// Arguments for `cargo xtask vm image build`.
pub struct ImageBuildArgs {
    pub os: String,
    pub arch: String,
    pub iso: PathBuf,
    pub test_signing: bool,
    pub test_ca: Option<PathBuf>,
    pub name: Option<String>,
    pub store: PathBuf,
    pub backend: Option<String>,
}

/// Arguments for `cargo xtask vm test`.
pub struct TestArgs {
    pub scenarios: Vec<String>,
    pub os: String,
    pub arch: String,
    pub backend: Option<String>,
    pub out: PathBuf,
    pub store: PathBuf,
    pub keep: bool,
    pub jobs: usize,
    pub msi: Option<PathBuf>,
}

/// Arguments for `cargo xtask vm matrix`.
pub struct MatrixArgs {
    pub profile: String,
    pub os: String,
    pub arch: String,
    pub backend: Option<String>,
    pub out: PathBuf,
    pub store: PathBuf,
    pub keep: bool,
}

fn select_backend(raw: Option<&str>) -> Result<BackendKind, String> {
    match raw {
        Some(s) => BackendKind::parse(s).map_err(|e| e.to_string()),
        None => Ok(BackendKind::host_default()),
    }
}

/// Builds a disposable Windows VM base image with `clean` snapshot and manifest.
pub fn run_image_build(args: &ImageBuildArgs) -> Result<(), String> {
    let os = GuestOs::parse(&args.os).map_err(|e| e.to_string())?;
    let arch = VmArch::parse(&args.arch).map_err(|e| e.to_string())?;
    let kind = select_backend(args.backend.as_deref())?;
    let cfg = ImageBuildConfig {
        os,
        arch,
        iso_path: args.iso.clone(),
        test_signing: args.test_signing,
        test_ca_cert_path: args.test_ca.clone(),
        name: args.name.clone(),
    };
    let store = ImageStore::new(args.store.clone());
    let clock = SystemClock::new();

    let manifest = match kind {
        BackendKind::QemuKvm => store.build(&cfg, &QemuKvmBackend::new(), &clock),
        BackendKind::HyperV => store.build(&cfg, &HyperVBackend::new(), &clock),
        BackendKind::Virtualization => store.build(&cfg, &VirtualizationBackend::new(), &clock),
        BackendKind::Mock => store.build(&cfg, &MockVmBackend::new(), &clock),
    }
    .map_err(|e| e.to_string())?;

    println!(
        "Built image `{}` (os={} build={} arch={} snapshot={} test_signing={} secure_boot={})",
        manifest.name,
        manifest.os,
        manifest.os_build,
        manifest.arch,
        manifest.base_snapshot,
        manifest.test_signing,
        manifest.secure_boot
    );
    println!("  disk:        {}", manifest.disk_path.display());
    println!(
        "  credentials: {} (host-side only; passwords never logged)",
        manifest.credentials_path.display()
    );
    Ok(())
}

/// Lists built VM images in `store`.
pub fn run_image_list(store_dir: &Path) -> Result<(), String> {
    let store = ImageStore::new(store_dir.to_path_buf());
    let manifests = store.list().map_err(|e| e.to_string())?;
    if manifests.is_empty() {
        println!("No VM images found in {}", store_dir.display());
        return Ok(());
    }
    println!(
        "{:<28} {:<16} {:<6} {:<12} {:<10} CREATED",
        "NAME", "OS", "ARCH", "BUILD", "TESTSIGN"
    );
    for m in manifests {
        println!(
            "{:<28} {:<16} {:<6} {:<12} {:<10} {}",
            m.name, m.os, m.arch, m.os_build, m.test_signing, m.created_utc
        );
    }
    Ok(())
}

/// Deletes a built VM image by name from `store`.
pub fn run_image_delete(name: &str, store_dir: &Path) -> Result<(), String> {
    let store = ImageStore::new(store_dir.to_path_buf());
    store.delete(name).map_err(|e| e.to_string())?;
    println!("Deleted VM image `{name}` from {}", store_dir.display());
    Ok(())
}

/// Runs declarative YAML scenarios from `tests/vm/scenarios/` (or explicit paths).
pub fn run_vm_test(root: &Path, args: &TestArgs) -> Result<bool, String> {
    let os = GuestOs::parse(&args.os).map_err(|e| e.to_string())?;
    let arch = VmArch::parse(&args.arch).map_err(|e| e.to_string())?;
    let kind = select_backend(args.backend.as_deref())?;

    let scenarios_dir = root.join("tests/vm/scenarios");
    let all_loaded = load_scenarios_from_dir(&scenarios_dir).map_err(|e| e.to_string())?;
    let selected: Vec<ScenarioSpec> = if args.scenarios.is_empty() {
        all_loaded.into_iter().map(|(_, s)| s).collect()
    } else {
        let mut chosen = Vec::new();
        for selector in &args.scenarios {
            let as_path = Path::new(selector);
            if as_path.is_file() {
                chosen.push(load_scenario_file(as_path).map_err(|e| e.to_string())?);
            } else if let Some((_, found)) = all_loaded.iter().find(|(_, s)| s.name == *selector) {
                chosen.push(found.clone());
            } else {
                let names = all_loaded
                    .iter()
                    .map(|(_, s)| s.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(format!(
                    "unknown scenario `{selector}`; available under tests/vm/scenarios/: {names}"
                ));
            }
        }
        chosen
    };

    let (base_disk, credentials) = resolve_base_disk(&args.store, os, arch, kind)?;
    let run_id = format!("test-{os}-{arch}");
    let mut opts = RunOptions::new(&run_id, os, arch, base_disk, args.out.clone());
    opts.keep = args.keep;
    opts.jobs = args.jobs.max(1);
    opts.hosted_runner = std::env::var("CI").is_ok_and(|v| v == "true");
    opts.real_sleep = kind != BackendKind::Mock;
    opts.credentials = credentials;
    if let Some(ref msi) = args.msi {
        opts.template_ctx
            .artefacts
            .insert("msi".to_owned(), msi.display().to_string());
    } else {
        opts.template_ctx
            .artefacts
            .insert("msi".to_owned(), r"C:\PalisadeTest\palisade.msi".to_owned());
    }

    let clock = Arc::new(SystemClock::new());
    let results = match kind {
        BackendKind::QemuKvm => {
            let b = Arc::new(QemuKvmBackend::new());
            b.check_prerequisites(arch).map_err(|e| e.to_string())?;
            run_scenarios_parallel(&selected, b, clock, &opts)
        }
        BackendKind::HyperV => {
            let b = Arc::new(HyperVBackend::new());
            b.check_prerequisites(arch).map_err(|e| e.to_string())?;
            run_scenarios_parallel(&selected, b, clock, &opts)
        }
        BackendKind::Virtualization => {
            let b = Arc::new(VirtualizationBackend::new());
            b.check_prerequisites(arch).map_err(|e| e.to_string())?;
            run_scenarios_parallel(&selected, b, clock, &opts)
        }
        BackendKind::Mock => {
            let b = Arc::new(MockVmBackend::new());
            run_scenarios_parallel(&selected, b, clock, &opts)
        }
    };

    let report_dir = args.out.join(&run_id);
    fs::create_dir_all(&report_dir)
        .map_err(|e| format!("cannot create {}: {e}", report_dir.display()))?;
    let suite = format!("vm-test.{os}.{arch}");
    let junit = write_scenario_junit_xml(&suite, &results);
    let md = write_scenario_markdown(&suite, &results);
    fs::write(report_dir.join("junit.xml"), junit)
        .map_err(|e| format!("cannot write junit.xml: {e}"))?;
    fs::write(report_dir.join("summary.md"), &md)
        .map_err(|e| format!("cannot write summary.md: {e}"))?;
    print!("{md}");

    let any_bad = results.iter().any(|r| {
        matches!(
            r.status,
            ScenarioStatus::Failed(_) | ScenarioStatus::Error(_)
        )
    });
    Ok(!any_bad)
}

/// Runs the Essential Eight file-type × user-writable location matrix and writes
/// JUnit XML, Markdown, and HTML matrix reports.
pub fn run_vm_matrix(args: &MatrixArgs) -> Result<bool, String> {
    let profile = MatrixProfile::parse(&args.profile).map_err(|e| e.to_string())?;
    let os = GuestOs::parse(&args.os).map_err(|e| e.to_string())?;
    let arch = VmArch::parse(&args.arch).map_err(|e| e.to_string())?;
    let kind = select_backend(args.backend.as_deref())?;

    let (base_disk, credentials) = resolve_base_disk(&args.store, os, arch, kind)?;
    let run_id = format!("matrix-{profile}-{os}-{arch}");
    let mut opts = MatrixRunOptions::new(&run_id, profile, os, arch, base_disk, args.out.clone());
    opts.keep = args.keep;
    opts.credentials = credentials;

    let clock = SystemClock::new();
    let report = match kind {
        BackendKind::QemuKvm => {
            let b = QemuKvmBackend::new();
            b.check_prerequisites(arch).map_err(|e| e.to_string())?;
            run_matrix(&b, &clock, &opts)
        }
        BackendKind::HyperV => {
            let b = HyperVBackend::new();
            b.check_prerequisites(arch).map_err(|e| e.to_string())?;
            run_matrix(&b, &clock, &opts)
        }
        BackendKind::Virtualization => {
            let b = VirtualizationBackend::new();
            b.check_prerequisites(arch).map_err(|e| e.to_string())?;
            run_matrix(&b, &clock, &opts)
        }
        BackendKind::Mock => {
            let mode = match profile {
                MatrixProfile::NoPalisade => MockEnforcementMode::NotInstalled,
                MatrixProfile::AuditOnly => MockEnforcementMode::Audit,
                MatrixProfile::E8Ml1 | MatrixProfile::E8Ml2 => MockEnforcementMode::Enforce,
            };
            let b = MockVmBackend::with_default_mode(mode);
            run_matrix(&b, &clock, &opts)
        }
    }
    .map_err(|e| e.to_string())?;

    let report_dir = args.out.join(&run_id);
    fs::create_dir_all(&report_dir)
        .map_err(|e| format!("cannot create {}: {e}", report_dir.display()))?;
    let junit = write_matrix_junit_xml(&report);
    let md = write_matrix_markdown(&report);
    let html = write_html_matrix_report(&report);
    fs::write(report_dir.join("junit.xml"), junit)
        .map_err(|e| format!("cannot write junit.xml: {e}"))?;
    fs::write(report_dir.join("summary.md"), &md)
        .map_err(|e| format!("cannot write summary.md: {e}"))?;
    fs::write(report_dir.join("matrix.html"), html)
        .map_err(|e| format!("cannot write matrix.html: {e}"))?;
    println!(
        "E8 matrix `{}` ({os}/{arch}): {} cells, {} passed, {} unexpected allows, {} other failures, {} errors, {} skipped",
        report.profile,
        report.cells.len(),
        report.passed(),
        report.unexpected_allows(),
        report.other_failures(),
        report.errors(),
        report.skipped()
    );
    println!("Reports written to {}", report_dir.display());
    Ok(report.is_success())
}

fn resolve_base_disk(
    store_dir: &Path,
    os: GuestOs,
    arch: VmArch,
    kind: BackendKind,
) -> Result<(PathBuf, Option<GuestCredentials>), String> {
    let store = ImageStore::new(store_dir.to_path_buf());
    let default_name = format!("{os}-{arch}");
    if let Ok(manifest) = store.get(&default_name) {
        let creds = GuestCredentials::read_host_file(&manifest.credentials_path).ok();
        return Ok((manifest.disk_path, creds));
    }
    if kind == BackendKind::Mock {
        return Ok((store_dir.join(format!("{default_name}.mock")), None));
    }
    Err(format!(
        "no base image `{default_name}` found in {}; build one with `cargo xtask vm image build --os {os} --arch {arch} --iso <path>` or pass `--backend mock`",
        store_dir.display()
    ))
}
