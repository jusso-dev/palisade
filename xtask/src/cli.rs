//! The `cargo xtask` command line (#29), declared with clap.
//!
//! Every command, sub-command and flag is a variant or field here, so
//! `cargo xtask help`, `cargo xtask <command> --help` and parsing come from
//! one declaration. Values that need checking beyond their type (a target
//! triple, a signer name, a shard, the fuzz time) are checked by the
//! command's own module, as before, so its rules and their tests stay in
//! one place. `src/help.rs` snapshots the rendered help of every command.

// The doc comments here are also clap's help text, which shows placeholders
// as `<commit>` and `<dir>`. Escaping them for rustdoc would put the escapes
// into `--help`, so rustdoc's HTML check is turned off for this module only.
#![allow(
    rustdoc::invalid_html_tags,
    reason = "doc comments are clap help text with <placeholder> arguments"
)]

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// Palisade repository automation.
#[derive(Debug, Parser)]
#[command(
    name = "cargo xtask",
    bin_name = "cargo xtask",
    about = "Palisade repository automation",
    disable_version_flag = true,
    help_expected = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Every command.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// The ADR tooling (docs/adr/PROCESS.md)
    #[command(subcommand)]
    Adr(AdrCommand),
    /// Run cargo-audit over the root and fuzz lockfiles, ignoring exactly the advisories deny.toml
    /// ignores
    Audit,
    /// Generate the synthetic 100,000-hash fleet and verify analytics against ground truth
    AnalyticsFleet,
    /// Compile or validate an offline application catalogue
    #[command(subcommand)]
    Catalogue(CatalogueCommand),
    /// Run the checks from .github/workflows/ci.yml locally
    Ci {
        /// Skip coverage, fuzz, docs, the book build, feature-powerset, msrv, package, sign-test
        /// and server-image
        #[arg(long)]
        fast: bool,
    },
    /// Run every criterion bench at <commit> and at the working tree, and fail if a median is more
    /// than 10% slower outside the noise (bench.yml)
    BenchCompare(Base),
    /// Check a commit message file against Conventional Commits (the opt-in commit-msg hook in
    /// .githooks/ runs this)
    CheckCommitMsg {
        /// The commit message file
        file: PathBuf,
    },
    /// No commercial vendor or product names in any file or path (docs/banned-terms.txt,
    /// docs/NAMING.md)
    CheckBannedTerms {
        /// Print the list line for a new term instead of checking
        #[arg(long, value_name = "term")]
        digest: Option<String>,
    },
    /// Enforce the allowed dependency directions between crates
    CheckDeps,
    /// Check that every crates/*/fuzz/Cargo.lock is current (cargo metadata --locked)
    CheckFuzzLocks,
    /// Fail if any file in the repository that starts like an executable (MZ) is not allowlisted
    /// in testdata/manifest.txt
    CheckTestdata,
    /// Enforce workspace inheritance of package fields, lints and dependency versions, and that
    /// every crate README documents its features
    CheckManifests,
    /// Reject real-looking private keys outside tests/fixtures/ and require TEST-ONLY markers on
    /// test key fixtures (#227)
    CheckSecrets,
    /// Enforce the duplicate-version budget, deny.toml ignore expiry and reasons, the cargo-vet
    /// criteria and exemption notes, and no audit.toml
    CheckSupplyChain,
    /// Enforce the unsafe-code allowlist (unsafe-allowlist.txt, ADR 0011)
    CheckUnsafe,
    /// Release-build the Windows binaries (with --msi, the installer package) or the Linux server,
    /// with symbols and size reports, as CI does (docs/packaging.md)
    Dist(DistArgs),
    /// Authenticode-sign and verify files (docs/releasing.md#code-signing)
    Sign(SignArgs),
    /// The release pipeline's steps (docs/releasing.md)
    #[command(subcommand)]
    Release(ReleaseCommand),
    /// The documentation site (docs/ci.md#documentation-site)
    #[command(subcommand)]
    Docs(DocsCommand),
    /// Print the dependency report: duplicates, third-party crates per crate, third-party unsafe
    /// counts and code that runs at build time
    DepsReport {
        /// Only when Cargo.lock changed since <commit>, adding cargo tree -d and unsafe changes
        #[arg(long, value_name = "commit")]
        base: Option<String>,
    },
    /// Write the CycloneDX SBOM of each release artefact set (docs/releasing.md#provenance)
    Sbom {
        /// Only this target triple (repeatable; default: every release target)
        #[arg(long, value_name = "triple")]
        target: Vec<String>,
        /// Where to write the SBOMs (default: target/dist/sbom)
        #[arg(long, value_name = "dir")]
        out: Option<PathBuf>,
    },
    /// Enforce the CI runner and action policy for .github/workflows, and that nothing under
    /// .github names a cloud-managed build service
    CheckWorkflows,
    /// Check the threat model's tables, and that every test, fuzz target and CI check it cites
    /// exists (docs/security/threat-model.md)
    ThreatCoverage,
    /// Summarise a nextest JUnit report for the GitHub job page
    TestSummary {
        /// The label for the summary
        label: String,
        /// The JUnit report
        junit: PathBuf,
    },
    /// Summarise a cargo-llvm-cov JSON summary for the GitHub job page
    CoverageSummary {
        /// The label for the summary
        label: String,
        /// The JSON summary
        coverage: PathBuf,
    },
    /// Fail if palisade-policy line coverage is lower than at <commit>; needs cargo-llvm-cov and
    /// cargo-nextest
    CoverageGate(Base),
    /// Build the generated test fixture corpus into target/fixtures/
    Fixtures,
    /// Check the corpus's hashes against testdata/golden/fixtures.txt
    Golden {
        /// Rewrite testdata/golden/fixtures.txt instead of checking it
        #[arg(long)]
        update: bool,
    },
    /// Build every cargo-fuzz target, seed it from the test fixtures and run it; needs the pinned
    /// nightly and cargo-fuzz
    Fuzz(FuzzArgs),
    /// Start a development server, run the fake agent against it (enrol, check in, upload its
    /// events) and check every event arrived; Linux and macOS (#334)
    E2e {
        /// Save the verified event stream to a new JSONL file for policy replay.
        #[arg(long, value_name = "PATH")]
        events_out: Option<PathBuf>,
    },
    /// The Windows integration test harness (#26, docs/testing.md#windows-integration-harness)
    #[command(subcommand)]
    Vm(VmCommand),
    /// The fleet lab: N enrolled Windows VMs managed from a remote console (#240,
    /// docs/testing.md#fleet-lab)
    #[command(subcommand)]
    Fleet(FleetCommand),
    /// Check palisade-fileid against the OS's own tooling and osquery over 500+ OS files, and
    /// write the summary (#331); Windows only
    GenFileidFixtures(GenFileidFixturesArgs),
}

/// Offline catalogue commands.
#[derive(Debug, Subcommand)]
pub enum CatalogueCommand {
    /// Write a signed release using a dedicated P-384 PKCS#8 DER content key
    Sign {
        /// Catalogue YAML/JSON file or source tree
        source: PathBuf,
        /// Private content key file, or - to read it from standard input
        key: PathBuf,
    },
    /// Measure coverage and score a 200-match sample against independent labels
    Pilot {
        /// Catalogue YAML/JSON file or source tree
        source: PathBuf,
        /// Observed device/application inventory JSON
        inventory: PathBuf,
        /// Independent reference labels JSON
        labels: PathBuf,
    },
    /// Validate the catalogue, including cross-entry references and identity rules
    Validate {
        /// Catalogue YAML/JSON file or source tree
        source: PathBuf,
    },
    /// Write the validated release JSON to standard output
    Build {
        /// Catalogue YAML/JSON file or source tree
        source: PathBuf,
    },
}

/// `gen-fileid-fixtures` options.
#[derive(Debug, Args)]
pub struct GenFileidFixturesArgs {
    /// The pal.exe to check (default: target/release/pal.exe)
    #[arg(
        long,
        value_name = "path",
        env = "PALISADE_PAL",
        hide_env_values = true
    )]
    pub pal: Option<PathBuf>,
    /// Where to write summary.md, summary.json and the raw answers
    #[arg(
        long,
        value_name = "dir",
        env = "PALISADE_CORPUS_OUT",
        hide_env_values = true,
        default_value = "target/os-corpus"
    )]
    pub out: PathBuf,
    /// osqueryi.exe, the test-only third source (never shipped with the agent, #370)
    #[arg(
        long,
        value_name = "path",
        env = "PALISADE_OSQUERY",
        hide_env_values = true
    )]
    pub osquery: Option<PathBuf>,
    /// Fail when osquery is not given
    #[arg(long)]
    pub require_osquery: bool,
    /// Also write the summary to testdata/os-corpus/windows-<arch>.json
    #[arg(long)]
    pub update: bool,
}

/// `vm` sub-commands.
#[derive(Debug, Subcommand)]
pub enum VmCommand {
    /// List the scenarios, and which need a real VM
    Scenarios,
    /// Run the scenarios on this machine, a disposable hosted Windows runner: install the package,
    /// enrol with a dev server, check in, upgrade, check protection and uninstall
    Hosted {
        /// The `dist --msi` output with the package to install
        #[arg(long, value_name = "dir")]
        current: PathBuf,
        /// The `dist --msi --bump-patch` output with the package to upgrade to
        #[arg(long, value_name = "dir")]
        next: PathBuf,
        /// Where to write junit.xml, summary.md and the collected logs
        #[arg(long, value_name = "dir", default_value = "target/vm-results/hosted")]
        out: PathBuf,
        /// Only this scenario and what it needs (repeatable)
        #[arg(long, value_name = "name")]
        scenario: Vec<String>,
        /// A PowerShell command for the corpus-check scenario (#331); it gets PALISADE_PAL and
        /// PALISADE_CORPUS_OUT
        #[arg(long, value_name = "command")]
        corpus_command: Option<String>,
        /// Python script to qualify the upgraded offline scanner against the dev server (#73)
        #[arg(long, value_name = "file")]
        offline_scan_script: Option<PathBuf>,
        /// Use this prebuilt dev server on a guest without a Rust toolchain
        #[arg(long, value_name = "exe")]
        server_exe: Option<Box<std::path::Path>>,
        /// Confirm this machine is disposable (implied when CI=true)
        #[arg(long)]
        disposable: bool,
    },
    /// Build, list, or delete disposable Windows VM base images
    #[command(subcommand)]
    Image(VmImageCommand),
    /// Run YAML integration test scenarios against a VM backend with parallel overlays and evidence collection
    Test {
        /// Scenario name (from tests/vm/scenarios/) or path to a YAML file (repeatable; default: all)
        #[arg(long, value_name = "name|path")]
        scenario: Vec<String>,
        /// Target guest OS image (win11-24h2, win11-23h2, win10-22h2, server2022-core, server2022, server2025-core, server2025)
        #[arg(long, value_name = "os", default_value = "win11-24h2")]
        os: String,
        /// Target CPU architecture (x64 or arm64)
        #[arg(long, value_name = "arch", default_value = "x64")]
        arch: String,
        /// Hypervisor backend (qemu-kvm, hyper-v, virtualization, or mock; default: host native)
        #[arg(long, value_name = "backend")]
        backend: Option<String>,
        /// Where to write JUnit XML, Markdown summaries, and per-scenario evidence
        #[arg(long, value_name = "dir", default_value = "target/vm-results")]
        out: PathBuf,
        /// Directory storing built base images and manifests
        #[arg(long, value_name = "dir", default_value = "target/vm-images")]
        store: PathBuf,
        /// Keep per-scenario overlay disks on disk after the run instead of deleting them
        #[arg(long)]
        keep: bool,
        /// Number of parallel VM overlays to run concurrently
        #[arg(long, value_name = "n", default_value_t = 1)]
        jobs: usize,
        /// Optional path to the Palisade MSI package expanded into {{artefact.msi}}
        #[arg(long, value_name = "path")]
        msi: Option<PathBuf>,
    },
    /// Run the Essential Eight 16 file-type by location execution matrix and write JUnit, Markdown, and HTML reports
    Matrix {
        /// Policy profile to evaluate (e8-ml1, e8-ml2, audit-only, or no-palisade)
        #[arg(long, value_name = "profile", default_value = "e8-ml2")]
        profile: String,
        /// Target guest OS image
        #[arg(long, value_name = "os", default_value = "win11-24h2")]
        os: String,
        /// Target CPU architecture (x64 or arm64)
        #[arg(long, value_name = "arch", default_value = "x64")]
        arch: String,
        /// Hypervisor backend (qemu-kvm, hyper-v, virtualization, or mock; default: host native)
        #[arg(long, value_name = "backend")]
        backend: Option<String>,
        /// Where to write junit.xml, summary.md, matrix.html, and failure evidence
        #[arg(long, value_name = "dir", default_value = "target/vm-results")]
        out: PathBuf,
        /// Directory storing built base images and manifests
        #[arg(long, value_name = "dir", default_value = "target/vm-images")]
        store: PathBuf,
        /// Keep the matrix VM overlay disk after completion
        #[arg(long)]
        keep: bool,
    },
}

/// `fleet` sub-commands (#240).
#[derive(Debug, Subcommand)]
pub enum FleetCommand {
    /// Clone N VMs from the harness `clean` image, enrol them silently and wait until every device
    /// is online
    Up(Box<FleetUpArgs>),
    /// Print every lab device: hostname, device id, agent version, policy revision, mode,
    /// connected-via, last check-in
    Status(FleetLabArgs),
    /// Run a scenario on every lab VM in parallel and write a Markdown report with per-VM evidence
    Exec {
        /// Scenario name (from tests/vm/scenarios/) or path to a YAML file
        scenario: String,
        #[command(flatten)]
        lab: FleetLabArgs,
        /// Optional path to the Palisade MSI package expanded into {{artefact.msi}}
        #[arg(long, value_name = "path")]
        msi: Option<PathBuf>,
    },
    /// Deregister every lab device, destroy the clones and delete the lab registration code
    Down {
        #[command(flatten)]
        lab: FleetLabArgs,
        /// Keep the clone disks after destroying the VMs
        #[arg(long)]
        keep: bool,
    },
    /// From any host: list devices, set the group mode, publish a policy and request check-ins
    /// through the server API, and assert each lands within its target time
    ConsoleCheck(FleetConsoleArgs),
    /// The hosted-runner smoke test: a local dev server, mock VMs and N fake agents through up,
    /// status, exec, console-check and down; needs no hypervisor
    Smoke {
        /// Number of fake agents (1 to 50)
        #[arg(long, value_name = "n", default_value_t = 5)]
        count: u32,
        /// Where to write the lab state, evidence and report: empty, new, or an earlier smoke
        /// run's output (replaced)
        #[arg(long, value_name = "dir", default_value = "target/fleet-smoke")]
        out: PathBuf,
    },
}

/// Where a fleet lab keeps its state.
#[derive(Debug, Args)]
pub struct FleetLabArgs {
    /// The lab directory: state, secrets (mode 0600), evidence and reports
    #[arg(long, value_name = "dir", default_value = "target/fleet-lab")]
    pub lab: PathBuf,
}

/// `fleet up` options.
#[derive(Debug, Args)]
pub struct FleetUpArgs {
    /// Number of VMs (1 to 64)
    #[arg(long, value_name = "n")]
    pub count: u32,
    /// Guest OS images, comma-separated, assigned round-robin (win11-24h2, server2025, ...)
    #[arg(
        long,
        value_name = "os[,os]",
        value_delimiter = ',',
        default_value = "win11-24h2"
    )]
    pub os: Vec<String>,
    /// Target CPU architecture (x64 or arm64)
    #[arg(long, value_name = "arch", default_value = "x64")]
    pub arch: String,
    /// `local` starts a development server on this host; a URL targets an existing server
    #[arg(long, value_name = "local|url", default_value = "local")]
    pub server: String,
    /// How guests reach the server: nat (forwarded to this host only), bridged or overlay
    #[arg(long, value_name = "profile", default_value = "nat")]
    pub network: String,
    /// The host bridge guests join for bridged and overlay networks
    #[arg(long, value_name = "name")]
    pub bridge: Option<String>,
    /// Address the local server binds for bridged and overlay networks (default: loopback)
    #[arg(long, value_name = "addr")]
    pub bind: Option<String>,
    /// DNS name guests and consoles use for the local server (default: localhost)
    #[arg(long, value_name = "name")]
    pub server_name: Option<String>,
    /// File holding the operator API token for a remote server (`*_file`; never pass it inline)
    #[arg(long, value_name = "path")]
    pub token_file: Option<PathBuf>,
    /// File holding a group-scoped registration code for a remote server (`*_file`)
    #[arg(long, value_name = "path")]
    pub code_file: Option<PathBuf>,
    /// File holding the remote server's CA pin (sha256/...)
    #[arg(long, value_name = "path")]
    pub ca_pin_file: Option<PathBuf>,
    /// The remote server's root CA certificate (PEM), when it is not in the system's roots
    #[arg(long, value_name = "path")]
    pub ca_file: Option<PathBuf>,
    /// A network guests may also reach under bridged or overlay, such as the overlay's range
    /// (repeatable; everything else is blocked)
    #[arg(long, value_name = "cidr")]
    pub allow_egress: Vec<String>,
    /// The remote server's group the lab code enrols into (needs an enrol:write token)
    #[arg(long, value_name = "uuid")]
    pub group: Option<String>,
    /// The Palisade MSI package installed on every guest
    #[arg(long, value_name = "path")]
    pub msi: Option<PathBuf>,
    /// Hypervisor backend (qemu-kvm, hyper-v, virtualization, or mock; default: host native)
    #[arg(long, value_name = "backend")]
    pub backend: Option<String>,
    /// Directory storing built base images and manifests
    #[arg(long, value_name = "dir", default_value = "target/vm-images")]
    pub store: PathBuf,
    /// Guest bootstrap hook run on every guest before the agent installs (overlay networks); it
    /// must join the guest to the operator's overlay and never print credentials
    #[arg(long, value_name = "path")]
    pub guest_bootstrap: Option<PathBuf>,
    /// Seconds every device has to show online
    #[arg(long, value_name = "secs", default_value_t = 900)]
    pub timeout: u64,
    /// Memory per VM in MiB
    #[arg(long, value_name = "mib", default_value_t = 4096)]
    pub memory_mib: u32,
    #[command(flatten)]
    pub lab: FleetLabArgs,
}

/// `fleet console-check` options.
#[derive(Debug, Args)]
pub struct FleetConsoleArgs {
    /// The server's admin URL; default: the lab's
    #[arg(long, value_name = "url")]
    pub server: Option<String>,
    /// File holding the operator API token (default: the lab's)
    #[arg(long, value_name = "path")]
    pub token_file: Option<PathBuf>,
    /// File holding the server's root CA certificate (PEM) for TLS (default: the lab's)
    #[arg(long, value_name = "path")]
    pub ca_file: Option<PathBuf>,
    /// The group to set the mode of and publish to (default: the lab's)
    #[arg(long, value_name = "uuid")]
    pub group: Option<String>,
    /// Number of devices expected online (default: the lab's)
    #[arg(long, value_name = "n")]
    pub expect: Option<u32>,
    /// Seconds a published revision has to reach every device
    #[arg(long, value_name = "secs", default_value_t = 60)]
    pub sla: u64,
    #[command(flatten)]
    pub lab: FleetLabArgs,
}

/// `vm image` sub-commands.
#[derive(Debug, Subcommand)]
pub enum VmImageCommand {
    /// Provision a disposable Windows base image from an ISO with autounattend.xml and a `clean` snapshot
    Build {
        /// Windows OS profile (win11-24h2, win11-23h2, win10-22h2, server2022-core, server2022, server2025-core, server2025)
        #[arg(long, value_name = "os")]
        os: String,
        /// Target CPU architecture (x64 or arm64)
        #[arg(long, value_name = "arch")]
        arch: String,
        /// Path to the Windows installation ISO on the host
        #[arg(long, value_name = "path")]
        iso: PathBuf,
        /// Enable Windows test signing (bcdedit /set testsigning on + reboot, Secure Boot off)
        #[arg(long)]
        test_signing: bool,
        /// Optional path to the #25 test CA certificate installed into the guest trusted root store
        #[arg(long, value_name = "path")]
        test_ca: Option<PathBuf>,
        /// Optional custom image name (default: <os>-<arch>[-testsign])
        #[arg(long, value_name = "name")]
        name: Option<String>,
        /// Directory where base images, manifests, and restricted host credentials are stored
        #[arg(long, value_name = "dir", default_value = "target/vm-images")]
        store: PathBuf,
        /// Hypervisor backend (qemu-kvm, hyper-v, virtualization, or mock; default: host native)
        #[arg(long, value_name = "backend")]
        backend: Option<String>,
    },
    /// List locally built Windows VM base images and their manifests
    List {
        /// Directory storing built base images and manifests
        #[arg(long, value_name = "dir", default_value = "target/vm-images")]
        store: PathBuf,
    },
    /// Delete a locally built Windows VM base image, its manifest, and its credentials
    Delete {
        /// Name of the image to delete (from `cargo xtask vm image list`)
        name: String,
        /// Directory storing built base images and manifests
        #[arg(long, value_name = "dir", default_value = "target/vm-images")]
        store: PathBuf,
    },
}

/// `--base <commit>`, required.
#[derive(Debug, Args)]
pub struct Base {
    /// The commit to compare with
    #[arg(long, value_name = "commit")]
    pub base: String,
}

/// `adr` sub-commands.
#[derive(Debug, Subcommand)]
pub enum AdrCommand {
    /// Copy docs/adr/0000-template.md to the next ADR number, as `proposed`
    New {
        /// The ADR's title
        title: String,
    },
    /// Regenerate the ADR index table in docs/adr/README.md
    Index,
    /// Check every ADR's file name, number, status, date and sections (Security impact included),
    /// supersession links, and that the index is current
    Lint,
}

/// `dist` options. `dist driver` is the sub-command; without it, a build.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct DistArgs {
    #[command(subcommand)]
    pub command: Option<DistCommand>,
    /// The target triple (default: this machine's)
    #[arg(long, value_name = "triple")]
    pub target: Option<String>,
    /// Also build and validate the installer package (Windows targets)
    #[arg(long)]
    pub msi: bool,
    /// Sign the executables and package with this signer
    #[arg(long, value_name = "signer")]
    pub sign: Option<String>,
    /// Where to write the output
    #[arg(long, value_name = "dir")]
    pub out: Option<PathBuf>,
    /// Build as the next patch version (the package upgrade test)
    #[arg(long)]
    pub bump_patch: bool,
    /// Warn about size changes against this earlier size report
    #[arg(long, value_name = "sizes.json")]
    pub compare_sizes: Option<PathBuf>,
    /// Package these prebuilt (and signed) executables instead of building them (needs --msi)
    #[arg(long, value_name = "dir")]
    pub from: Option<PathBuf>,
    /// Sign without a timestamp server (the CI test of the signing path only)
    #[arg(long)]
    pub no_timestamp: bool,
}

/// `dist` sub-commands.
#[derive(Debug, Subcommand)]
pub enum DistCommand {
    /// Explain how the optional kernel driver is packaged (local-only, #8)
    Driver,
}

impl DistArgs {
    /// The arguments as `dist::parse_args` reads them, which checks the
    /// values and how they combine.
    pub fn to_words(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut flag = |name: &str, value: Option<String>| {
            if let Some(v) = value {
                out.push(name.to_owned());
                out.push(v);
            }
        };
        flag("--target", self.target.clone());
        flag("--sign", self.sign.clone());
        flag("--out", self.out.as_ref().map(|p| p.display().to_string()));
        flag(
            "--compare-sizes",
            self.compare_sizes.as_ref().map(|p| p.display().to_string()),
        );
        flag(
            "--from",
            self.from.as_ref().map(|p| p.display().to_string()),
        );
        for (set, name) in [
            (self.msi, "--msi"),
            (self.bump_patch, "--bump-patch"),
            (self.no_timestamp, "--no-timestamp"),
        ] {
            if set {
                out.push(name.to_owned());
            }
        }
        out
    }
}

/// `sign` options.
#[derive(Debug, Args)]
pub struct SignArgs {
    /// The signer: none, test-ca, pfx or cloud-hsm
    #[arg(long, value_name = "signer", required = true)]
    pub signer: String,
    /// Only verify the files' signatures
    #[arg(long)]
    pub verify: bool,
    /// Sign without a timestamp server (the CI test of the signing path only)
    #[arg(long)]
    pub no_timestamp: bool,
    /// The files to sign
    #[arg(required = true, value_name = "file")]
    pub files: Vec<PathBuf>,
}

impl SignArgs {
    /// The parsed `sign` arguments. Built from the typed fields rather than
    /// re-parsed from words, so a file operand after `--` (even one named
    /// `--verify`) stays a file and never becomes a flag.
    pub fn to_args(&self) -> Result<crate::release::sign::Args, String> {
        Ok(crate::release::sign::Args {
            kind: crate::release::sign::Kind::parse(&self.signer)?,
            verify_only: self.verify,
            no_timestamp: self.no_timestamp,
            files: self.files.clone(),
        })
    }
}

/// `release` sub-commands.
#[derive(Debug, Subcommand)]
pub enum ReleaseCommand {
    /// Bump the version and write the changelog section (RELEASE_DATE gives the date)
    Prepare {
        /// The new version
        version: String,
    },
    /// Check that a tag names the workspace version
    CheckTag {
        /// The tag
        tag: String,
    },
    /// Print a version's release notes from CHANGELOG.md
    Notes {
        /// The version
        version: String,
    },
    /// Write SHA256SUMS for every file in a directory
    Checksums {
        /// The directory
        dir: PathBuf,
    },
    /// Check every file in a directory against its SHA256SUMS
    VerifyChecksums {
        /// The directory
        dir: PathBuf,
    },
    /// Check the release's provenance inputs: an SBOM for every artefact set, listed in SHA256SUMS
    Provenance {
        /// The directory with the release files
        dir: PathBuf,
    },
    /// Regenerate the SBOMs from this checkout and check those in a directory match byte for byte
    VerifySboms {
        /// The directory with the release SBOMs
        dir: PathBuf,
    },
    /// Compare two builds of one commit file by file; packages are known not to reproduce
    CompareBuilds {
        /// The first build's output directory
        a: PathBuf,
        /// The second build's output directory
        b: PathBuf,
        /// Report differences without failing (the reproducibility job is advisory)
        #[arg(long)]
        advisory: bool,
    },
    /// Verify every signature in a directory, including inside packages
    Verify {
        /// The directory
        dir: PathBuf,
        /// Accept signatures without a timestamp
        #[arg(long)]
        allow_untimestamped: bool,
    },
}

/// `docs` sub-commands.
#[derive(Debug, Subcommand)]
pub enum DocsCommand {
    /// Regenerate the reference pages in docs/book/src/reference/generated
    Generate,
    /// Fail if the generated pages are stale, or a doc page is not in the book, is not accessible,
    /// or has an untested example
    Check,
    /// Build the book into target/book (warnings are errors), then check every internal link;
    /// needs mdbook, mdbook-mermaid-ssr, a headless browser and lychee
    Build {
        /// The published site's path, for absolute links
        #[arg(long, value_name = "path")]
        site_url: Option<String>,
    },
    /// Stage the book and serve it at http://127.0.0.1:3000/ with mdbook serve, until interrupted;
    /// run it again after editing a page (links are checked by docs build)
    Serve {
        /// The port to listen on, 1024 to 65535 (default 3000)
        #[arg(long, value_name = "n")]
        port: Option<String>,
        /// Open the book in a browser
        #[arg(long)]
        open: bool,
    },
    /// Assemble the GitHub Pages tree: the book and the Rust API docs under <dir>/<version>/, the
    /// version list and the root redirect
    Assemble {
        /// The output directory
        dir: PathBuf,
        /// The docs version
        #[arg(long, value_name = "latest|vX.Y")]
        version: String,
    },
    /// Print the docs version for a ref: latest for main, vX.Y for tag vX.Y.Z
    VersionForRef {
        /// The git ref
        #[arg(value_name = "git ref")]
        git_ref: String,
    },
}

/// `fuzz` options.
#[derive(Debug, Args)]
pub struct FuzzArgs {
    /// Seconds per target (default 60, at most 3600)
    #[arg(long, value_name = "N")]
    pub seconds: Option<String>,
    /// Only this target
    #[arg(long, value_name = "NAME", conflicts_with = "shard")]
    pub target: Option<String>,
    /// Only every N-th target starting at index I (as CI's shards do)
    #[arg(long, value_name = "I/N")]
    pub shard: Option<String>,
}

impl FuzzArgs {
    /// The arguments as `fuzz::parse_args` reads them.
    pub fn to_words(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (name, value) in [
            ("--seconds", &self.seconds),
            ("--target", &self.target),
            ("--shard", &self.shard),
        ] {
            if let Some(v) = value {
                out.push(name.to_owned());
                out.push(v.clone());
            }
        }
        out
    }
}
