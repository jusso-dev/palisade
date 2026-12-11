//! Built-in versioned curated developer toolchain catalogue (#165).
//!
//! Covers all ten developer tool families with vendor-neutral publisher/product
//! templates, risk documentation, suggested [`TrustMode`], and explicit
//! ISM-1544 blocklist-conflict flags (`blocklist_conflict: true` for the
//! platform build engine, managed `.NET` host, interactive compilers/REPLs,
//! and WSL subsystem binaries).
//!
//! Enabling any catalogue entry marked `blocklist_conflict: true` via
//! [`enable_catalogue_entry`] automatically emits a pending
//! [`BlocklistExceptionRecord`] (#172) that requires governance approval
//! before enforcement trusts the toolchain.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::model::{
    BlocklistExceptionRecord, DEFAULT_CHAIN_MAX_DEPTH, InterpreterAction, InterpreterRestriction,
    OutputLocation, OutputType, ProcessMatcher, Toolchain, ToolchainKind, TrustMode, VersionBound,
    validate_toolchain,
};
use super::package_policy::{InstallScriptsPolicy, PackagePolicy, TrustFetchedBinaries};

/// Version of the built-in curated toolchain catalogue.
pub const CATALOGUE_VERSION: u32 = 1;

/// Generic developer tool family represented in the built-in catalogue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolchainFamily {
    /// C and C++ compilers and linkers.
    CcCompilerLinker,
    /// Platform build orchestration engine and SDK hosts.
    PlatformBuildEngine,
    /// Rust toolchain (`rustup`, `cargo`, `rustc`).
    Rust,
    /// Go compiler and toolchain.
    Go,
    /// JDK and JVM build wrappers (Maven / Gradle).
    JvmBuildTools,
    /// JavaScript runtimes and package managers.
    JsRuntimePkgMgr,
    /// Python runtime and pip package manager.
    PythonPip,
    /// Git version control system.
    GitVcs,
    /// Developer IDEs and code editors.
    IdeEditor,
    /// OCI container build and runtime CLIs.
    ContainerCli,
}

impl ToolchainFamily {
    /// All ten canonical developer tool families in deterministic order.
    pub const ALL: [Self; 10] = [
        Self::CcCompilerLinker,
        Self::PlatformBuildEngine,
        Self::Rust,
        Self::Go,
        Self::JvmBuildTools,
        Self::JsRuntimePkgMgr,
        Self::PythonPip,
        Self::GitVcs,
        Self::IdeEditor,
        Self::ContainerCli,
    ];

    /// Stable snake-case token for the family.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CcCompilerLinker => "cc_compiler_linker",
            Self::PlatformBuildEngine => "platform_build_engine",
            Self::Rust => "rust",
            Self::Go => "go",
            Self::JvmBuildTools => "jvm_build_tools",
            Self::JsRuntimePkgMgr => "js_runtime_pkg_mgr",
            Self::PythonPip => "python_pip",
            Self::GitVcs => "git_vcs",
            Self::IdeEditor => "ide_editor",
            Self::ContainerCli => "container_cli",
        }
    }
}

/// One curated, opt-in entry in the built-in toolchain catalogue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogueEntry {
    /// Stable catalogue entry identifier.
    pub id: String,
    /// Tool family classification.
    pub family: ToolchainFamily,
    /// Human-readable vendor-neutral display name.
    pub name: String,
    /// Concise summary of the toolchain.
    pub description: String,
    /// Explicit security risk guidance shown to administrators before opting in.
    pub risk_notes: String,
    /// Narrowest recommended trust mode for this toolchain.
    pub suggested_trust_mode: TrustMode,
    /// True when this toolchain conflicts with ISM-1544 recommended blocklist items
    /// and therefore requires a governed exception (#172) and approval.
    pub blocklist_conflict: bool,
    /// Relevant Essential Eight / ISM control references.
    pub ism_controls: Vec<String>,
    /// Starter [`Toolchain`] template instantiated by [`enable_catalogue_entry`].
    pub template: Toolchain,
}

/// Versioned container of curated toolchain catalogue entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolchainCatalogue {
    /// Schema/content version of this catalogue.
    pub version: u32,
    /// Curated toolchain entries.
    pub entries: Vec<CatalogueEntry>,
}

impl ToolchainCatalogue {
    /// Finds a catalogue entry by its stable identifier.
    #[must_use]
    pub fn find(&self, id: &str) -> Option<&CatalogueEntry> {
        self.entries.iter().find(|entry| entry.id == id)
    }

    /// Returns all entries belonging to `family`.
    #[must_use]
    pub fn by_family(&self, family: ToolchainFamily) -> Vec<&CatalogueEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.family == family)
            .collect()
    }

    /// Returns all entries that conflict with the ISM-1544 blocklist.
    #[must_use]
    pub fn blocklist_conflicts(&self) -> Vec<&CatalogueEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.blocklist_conflict)
            .collect()
    }
}

/// Error returned when enabling a catalogue entry fails validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnableError {
    /// Governance metadata (`owner`, `justification`, or `review_by`) was missing or invalid.
    ValidationFailed(Vec<String>),
}

impl fmt::Display for EnableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ValidationFailed(msgs) => {
                write!(f, "failed to enable toolchain: {}", msgs.join("; "))
            }
        }
    }
}

impl std::error::Error for EnableError {}

/// Result of enabling a curated catalogue entry on a developer profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnableOutcome {
    /// Materialized and validated [`Toolchain`] definition.
    pub toolchain: Toolchain,
    /// Pending ISM-1544 exception record emitted automatically when
    /// `entry.blocklist_conflict` is `true`.
    pub exception_record: Option<BlocklistExceptionRecord>,
}

/// Instantiates a [`CatalogueEntry`] for a developer profile with governance metadata
/// and configured developer folders.
///
/// When `entry.blocklist_conflict` is `true`, an ISM-1544 [`BlocklistExceptionRecord`]
/// with `status = PendingApproval` and `requires_approval = true` is automatically created.
pub fn enable_catalogue_entry(
    entry: &CatalogueEntry,
    owner: impl Into<String>,
    justification: impl Into<String>,
    review_by: impl Into<String>,
    dev_folders: &[String],
) -> Result<EnableOutcome, EnableError> {
    let owner = owner.into();
    let justification = justification.into();
    let review_by = review_by.into();

    let mut tc = entry.template.clone();
    tc.owner = owner.clone();
    tc.justification = justification.clone();
    tc.review_by = review_by.clone();
    tc.blocklist_conflict = entry.blocklist_conflict;
    tc.output_locations = dev_folders
        .iter()
        .map(|folder| OutputLocation {
            path: folder.clone(),
            is_dev_folder: true,
            acl_validated: true,
        })
        .collect();

    let report = validate_toolchain(&tc);
    if !report.is_valid() {
        let errs = report
            .issues
            .into_iter()
            .filter(|i| i.is_error())
            .map(|i| format!("{}: {}", i.field, i.message))
            .collect();
        return Err(EnableError::ValidationFailed(errs));
    }

    let exception_record = entry
        .blocklist_conflict
        .then(|| BlocklistExceptionRecord::new_pending(&tc.id, owner, justification, review_by));

    Ok(EnableOutcome {
        toolchain: tc,
        exception_record,
    })
}

fn default_shell_restrictions() -> Vec<InterpreterRestriction> {
    vec![
        InterpreterRestriction {
            interpreter: "cmd.exe".to_owned(),
            action: InterpreterAction::AllowListedArgsOnly,
            allowed_arg_prefixes: vec!["/c".to_owned()],
            denied_arg_tokens: vec!["powershell".to_owned(), "certutil".to_owned()],
        },
        InterpreterRestriction {
            interpreter: "powershell.exe".to_owned(),
            action: InterpreterAction::Deny,
            allowed_arg_prefixes: Vec::new(),
            denied_arg_tokens: vec!["-enc".to_owned(), "-encodedcommand".to_owned()],
        },
    ]
}

fn pub_prod(publisher: &str, product: &str, min_version: Option<VersionBound>) -> ProcessMatcher {
    ProcessMatcher::PublisherProduct {
        publisher: publisher.to_owned(),
        product: product.to_owned(),
        min_version,
    }
}

fn base_template(
    id: &str,
    name: &str,
    kind: ToolchainKind,
    trust_mode: TrustMode,
    processes: Vec<ProcessMatcher>,
    blocklist_conflict: bool,
) -> Toolchain {
    Toolchain {
        id: id.to_owned(),
        name: name.to_owned(),
        kind,
        processes,
        trust_mode,
        max_depth: DEFAULT_CHAIN_MAX_DEPTH,
        output_types: OutputType::default_types(),
        output_locations: Vec::new(),
        trusted_children: Vec::new(),
        network_origin_guard: true,
        trust_fetched: false,
        package_policy: None,
        interpreter_restrictions: default_shell_restrictions(),
        requires_dev_mode: true,
        blocklist_conflict,
        review_by: "2027-01-01".to_owned(),
        owner: "template-owner".to_owned(),
        justification: "template-justification".to_owned(),
    }
}

/// Returns the built-in versioned curated toolchain catalogue covering all 10
/// developer tool families and ISM-1544 blocklist-conflict entries.
#[must_use]
pub fn builtin_catalogue() -> ToolchainCatalogue {
    let entries = vec![
        // 1. C/C++ compilers and linkers
        CatalogueEntry {
            id: "cc-compiler-linker".to_owned(),
            family: ToolchainFamily::CcCompilerLinker,
            name: "C/C++ Compiler and Linker Suite".to_owned(),
            description: "Native C and C++ compiler drivers, assemblers, and linkers producing PE binaries.".to_owned(),
            risk_notes: "Compiles arbitrary source code into native executables; scope outputs strictly to developer folders and disallow untrusted plugin loads.".to_owned(),
            suggested_trust_mode: TrustMode::OutputsInDevFolders,
            blocklist_conflict: false,
            ism_controls: vec!["ISM-0955".to_owned(), "ISM-1471".to_owned(), "ISM-0846".to_owned()],
            template: base_template(
                "cc-compiler-linker",
                "C/C++ Compiler and Linker Suite",
                ToolchainKind::Compiler,
                TrustMode::OutputsInDevFolders,
                vec![
                    pub_prod(
                        "Platform Native Toolchain Publisher",
                        "C/C++ Optimizing Compiler",
                        Some(VersionBound::new(19, 30, 0, 0)),
                    ),
                    pub_prod(
                        "LLVM Project",
                        "Clang C/C++ Compiler",
                        Some(VersionBound::new(17, 0, 0, 0)),
                    ),
                ],
                false,
            ),
        },
        // 2a. Platform build engine (blocklist conflict!)
        CatalogueEntry {
            id: "platform-build-engine".to_owned(),
            family: ToolchainFamily::PlatformBuildEngine,
            name: "Platform Build Engine".to_owned(),
            description: "XML/project-graph build orchestration engine used to compile native and managed projects.".to_owned(),
            risk_notes: "Can execute inline build tasks and arbitrary code from project files; listed on ISM-1544 recommended blocklist and requires an approved exception.".to_owned(),
            suggested_trust_mode: TrustMode::ChainedBuilder,
            blocklist_conflict: true,
            ism_controls: vec![
                "ISM-1544".to_owned(),
                "ISM-1471".to_owned(),
                "ISM-1491".to_owned(),
            ],
            template: base_template(
                "platform-build-engine",
                "Platform Build Engine",
                ToolchainKind::BuildEngine,
                TrustMode::ChainedBuilder,
                vec![pub_prod(
                    "Platform Build Tools Publisher",
                    "Platform Build Engine",
                    Some(VersionBound::new(17, 0, 0, 0)),
                )],
                true,
            ),
        },
        // 2b. Managed .NET SDK host (blocklist conflict!)
        CatalogueEntry {
            id: "dotnet-sdk-host".to_owned(),
            family: ToolchainFamily::PlatformBuildEngine,
            name: "Managed .NET SDK Host".to_owned(),
            description: "Managed runtime CLI host for building, restoring, and testing .NET projects.".to_owned(),
            risk_notes: "Executes arbitrary managed assemblies and MSIL code; listed on ISM-1544 recommended blocklist and requires an approved exception.".to_owned(),
            suggested_trust_mode: TrustMode::ChainedBuilder,
            blocklist_conflict: true,
            ism_controls: vec!["ISM-1544".to_owned(), "ISM-1471".to_owned()],
            template: base_template(
                "dotnet-sdk-host",
                "Managed .NET SDK Host",
                ToolchainKind::BuildEngine,
                TrustMode::ChainedBuilder,
                vec![pub_prod(
                    "Platform Runtime Publisher",
                    "Managed Runtime SDK Host",
                    Some(VersionBound::new(8, 0, 0, 0)),
                )],
                true,
            ),
        },
        // 3. Rust toolchain (rustup, cargo, rustc)
        CatalogueEntry {
            id: "rust-toolchain".to_owned(),
            family: ToolchainFamily::Rust,
            name: "Rust Toolchain (rustup, cargo, rustc)".to_owned(),
            description: "Rust toolchain manager, workspace builder, and native compiler.".to_owned(),
            risk_notes: "Cargo build scripts (build.rs) and procedural macros execute arbitrary Rust code at compile time; keep network_origin_guard enabled so downloaded binaries are not trusted as built outputs.".to_owned(),
            suggested_trust_mode: TrustMode::OutputsInDevFolders,
            blocklist_conflict: false,
            ism_controls: vec!["ISM-0955".to_owned(), "ISM-1471".to_owned(), "ISM-0846".to_owned()],
            template: base_template(
                "rust-toolchain",
                "Rust Toolchain (rustup, cargo, rustc)",
                ToolchainKind::Compiler,
                TrustMode::OutputsInDevFolders,
                vec![
                    pub_prod(
                        "Rust Project Developers",
                        "Cargo Package Builder",
                        Some(VersionBound::new(1, 80, 0, 0)),
                    ),
                    pub_prod(
                        "Rust Project Developers",
                        "Rust Compiler",
                        Some(VersionBound::new(1, 80, 0, 0)),
                    ),
                    pub_prod(
                        "Rust Project Developers",
                        "Rustup Toolchain Multiplexer",
                        Some(VersionBound::new(1, 27, 0, 0)),
                    ),
                ],
                false,
            ),
        },
        // 4. Go toolchain
        CatalogueEntry {
            id: "go-toolchain".to_owned(),
            family: ToolchainFamily::Go,
            name: "Go Toolchain".to_owned(),
            description: "Go compiler, module builder, and test harness.".to_owned(),
            risk_notes: "Can download modules and invoke cgo native compilers; keep network_origin_guard enabled and bound outputs to developer folders.".to_owned(),
            suggested_trust_mode: TrustMode::OutputsInDevFolders,
            blocklist_conflict: false,
            ism_controls: vec!["ISM-0955".to_owned(), "ISM-1471".to_owned()],
            template: base_template(
                "go-toolchain",
                "Go Toolchain",
                ToolchainKind::Compiler,
                TrustMode::OutputsInDevFolders,
                vec![pub_prod(
                    "Go Language Project",
                    "Go Programming Language Toolchain",
                    Some(VersionBound::new(1, 22, 0, 0)),
                )],
                false,
            ),
        },
        // 5. JDK and build tools (Maven/Gradle wrappers)
        CatalogueEntry {
            id: "jvm-build-tools".to_owned(),
            family: ToolchainFamily::JvmBuildTools,
            name: "JDK and JVM Build Wrappers (Maven/Gradle)".to_owned(),
            description: "Java Development Kit compiler and project-scoped Maven/Gradle build wrappers.".to_owned(),
            risk_notes: "Build plugins and Gradle scripts execute arbitrary JVM code during builds; restrict child shells and pin internal artifact repositories.".to_owned(),
            suggested_trust_mode: TrustMode::ChainedBuilder,
            blocklist_conflict: false,
            ism_controls: vec!["ISM-1471".to_owned(), "ISM-1491".to_owned()],
            template: base_template(
                "jvm-build-tools",
                "JDK and JVM Build Wrappers (Maven/Gradle)",
                ToolchainKind::BuildEngine,
                TrustMode::ChainedBuilder,
                vec![pub_prod(
                    "OpenJDK Community",
                    "OpenJDK Development Kit",
                    Some(VersionBound::new(21, 0, 0, 0)),
                )],
                false,
            ),
        },
        // 6. JS runtimes and package managers
        {
            let mut tc = base_template(
                "js-runtime-pkg-mgr",
                "JavaScript Runtime and Package Manager",
                ToolchainKind::PackageManager,
                TrustMode::OutputsInDevFolders,
                vec![pub_prod(
                    "OpenJS Runtime Project",
                    "JavaScript Runtime and Package CLI",
                    Some(VersionBound::new(20, 0, 0, 0)),
                )],
                false,
            );
            tc.package_policy = Some(PackagePolicy {
                registries: Vec::new(),
                install_scripts: InstallScriptsPolicy::Contain,
                trust_fetched_binaries: TrustFetchedBinaries::SignedOnly,
                trusted_binary_publishers: Vec::new(),
                lockfile_hashes: true,
                allowed_cache_roots: Vec::new(),
            });
            CatalogueEntry {
                id: "js-runtime-pkg-mgr".to_owned(),
                family: ToolchainFamily::JsRuntimePkgMgr,
                name: "JavaScript Runtime and Package Manager".to_owned(),
                description: "JavaScript runtime host and package manager with contained install scripts.".to_owned(),
                risk_notes: "Can execute arbitrary lifecycle install scripts from third-party packages; default policy contains install scripts and requires signed fetched binaries.".to_owned(),
                suggested_trust_mode: TrustMode::OutputsInDevFolders,
                blocklist_conflict: false,
                ism_controls: vec!["ISM-0955".to_owned(), "ISM-1471".to_owned(), "ISM-1491".to_owned()],
                template: tc,
            }
        },
        // 7. Python and pip
        {
            let mut tc = base_template(
                "python-pip",
                "Python Runtime and Pip Package Manager",
                ToolchainKind::PackageManager,
                TrustMode::OutputsInDevFolders,
                vec![pub_prod(
                    "Python Software Foundation",
                    "Python Runtime",
                    Some(VersionBound::new(3, 11, 0, 0)),
                )],
                false,
            );
            tc.package_policy = Some(PackagePolicy {
                registries: Vec::new(),
                install_scripts: InstallScriptsPolicy::Contain,
                trust_fetched_binaries: TrustFetchedBinaries::SignedOnly,
                trusted_binary_publishers: Vec::new(),
                lockfile_hashes: true,
                allowed_cache_roots: Vec::new(),
            });
            CatalogueEntry {
                id: "python-pip".to_owned(),
                family: ToolchainFamily::PythonPip,
                name: "Python Runtime and Pip Package Manager".to_owned(),
                description: "Python interpreter and pip package manager scoped to project virtual environments.".to_owned(),
                risk_notes: "Source distributions execute arbitrary setup code during install; default policy contains install scripts and limits venv shims to dev folders.".to_owned(),
                suggested_trust_mode: TrustMode::OutputsInDevFolders,
                blocklist_conflict: false,
                ism_controls: vec!["ISM-0955".to_owned(), "ISM-1471".to_owned(), "ISM-1491".to_owned()],
                template: tc,
            }
        },
        // 8. Git VCS
        CatalogueEntry {
            id: "git-vcs".to_owned(),
            family: ToolchainFamily::GitVcs,
            name: "Git Version Control CLI".to_owned(),
            description: "Distributed version control command-line client.".to_owned(),
            risk_notes: "Repository hooks and credential helpers can execute arbitrary scripts; default trust_mode is run_only so checked-out executables are never trusted automatically.".to_owned(),
            suggested_trust_mode: TrustMode::RunOnly,
            blocklist_conflict: false,
            ism_controls: vec!["ISM-1471".to_owned(), "ISM-0846".to_owned()],
            template: base_template(
                "git-vcs",
                "Git Version Control CLI",
                ToolchainKind::Vcs,
                TrustMode::RunOnly,
                vec![pub_prod(
                    "Git for Windows Project",
                    "Git Distributed Version Control",
                    Some(VersionBound::new(2, 43, 0, 0)),
                )],
                false,
            ),
        },
        // 9. Common IDEs and editors
        {
            let mut tc = base_template(
                "developer-ide",
                "Developer IDE and Code Editor",
                ToolchainKind::Ide,
                TrustMode::ChildrenReevaluate,
                vec![pub_prod(
                    "Developer IDE Publisher",
                    "Integrated Development Environment",
                    Some(VersionBound::new(1, 0, 0, 0)),
                )],
                false,
            );
            tc.trusted_children = Vec::new();
            CatalogueEntry {
                id: "developer-ide".to_owned(),
                family: ToolchainFamily::IdeEditor,
                name: "Developer IDE and Code Editor".to_owned(),
                description: "Signed code editor or IDE whose spawned build tools are re-evaluated rather than blindly trusted.".to_owned(),
                risk_notes: "Workspace extensions and tasks can spawn arbitrary terminals; keep trust_mode at children_reevaluate instead of blanket IDE child inheritance.".to_owned(),
                suggested_trust_mode: TrustMode::ChildrenReevaluate,
                blocklist_conflict: false,
                ism_controls: vec!["ISM-1471".to_owned(), "ISM-0846".to_owned()],
                template: tc,
            }
        },
        // 10. Container CLIs
        CatalogueEntry {
            id: "container-cli".to_owned(),
            family: ToolchainFamily::ContainerCli,
            name: "OCI Container Build and Runtime CLI".to_owned(),
            description: "Command-line interface for building and running OCI containers in local development.".to_owned(),
            risk_notes: "Container builds can pull remote base images and mount host directories; default trust_mode is run_only so exported host binaries are not automatically trusted.".to_owned(),
            suggested_trust_mode: TrustMode::RunOnly,
            blocklist_conflict: false,
            ism_controls: vec!["ISM-1471".to_owned(), "ISM-0846".to_owned()],
            template: base_template(
                "container-cli",
                "OCI Container Build and Runtime CLI",
                ToolchainKind::ContainerCli,
                TrustMode::RunOnly,
                vec![pub_prod(
                    "OCI Container Runtime Project",
                    "OCI Container CLI",
                    Some(VersionBound::new(24, 0, 0, 0)),
                )],
                false,
            ),
        },
        // Additional ISM-1544 blocklist-conflict entry: interactive compilers / REPLs
        CatalogueEntry {
            id: "interactive-compiler-repl".to_owned(),
            family: ToolchainFamily::PlatformBuildEngine,
            name: "Interactive Compiler and Language REPL".to_owned(),
            description: "Interactive language compiler / REPL host (such as managed script hosts).".to_owned(),
            risk_notes: "Interactive compilers and REPLs can compile and run arbitrary code in memory; listed on ISM-1544 recommended blocklist and requires an approved exception.".to_owned(),
            suggested_trust_mode: TrustMode::RunOnly,
            blocklist_conflict: true,
            ism_controls: vec!["ISM-1544".to_owned(), "ISM-1491".to_owned()],
            template: base_template(
                "interactive-compiler-repl",
                "Interactive Compiler and Language REPL",
                ToolchainKind::LanguageRuntime,
                TrustMode::RunOnly,
                vec![pub_prod(
                    "Platform Runtime Publisher",
                    "Interactive Script Compiler",
                    Some(VersionBound::new(4, 0, 0, 0)),
                )],
                true,
            ),
        },
        // Additional ISM-1544 blocklist-conflict entry: WSL binaries
        CatalogueEntry {
            id: "wsl-subsystem-bridge".to_owned(),
            family: ToolchainFamily::ContainerCli,
            name: "Windows Subsystem for Linux (WSL) Host Binaries".to_owned(),
            description: "WSL launcher binaries bridging host tooling with Linux developer environments.".to_owned(),
            risk_notes: "WSL binaries can execute ELF payloads outside host PE code integrity; listed on ISM-1544 recommended blocklist and requires an approved exception.".to_owned(),
            suggested_trust_mode: TrustMode::RunOnly,
            blocklist_conflict: true,
            ism_controls: vec!["ISM-1544".to_owned(), "ISM-1471".to_owned()],
            template: base_template(
                "wsl-subsystem-bridge",
                "Windows Subsystem for Linux (WSL) Host Binaries",
                ToolchainKind::Other,
                TrustMode::RunOnly,
                vec![ProcessMatcher::ProtectedPath {
                    path: r"%WinDir%\System32\wsl.exe".to_owned(),
                    acl_validated: true,
                }],
                true,
            ),
        },
    ];

    ToolchainCatalogue {
        version: CATALOGUE_VERSION,
        entries,
    }
}
