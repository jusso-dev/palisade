//! Curated `v1` developer policy templates for all eight developer personas (#171).
//!
//! Interactive developer personas ship in [`TemplateMode::Audit`] with the
//! dedicated `ai-assistants` section included. The `build-agent` persona ships
//! in [`TemplateMode::Enforce`] with toolchain trust, no interactive dev mode,
//! CI signing only (#167), and no interactive AI assistant allowances.

use super::ai_assistants::{ai_assistant_policy, ai_assistants_rule_set};
use super::model::{
    CompensatingControl, DevTemplate, DraftException, ExceptionDraftStatus, ExpectedDecision,
    PersonaId, RuleAction, TEMPLATE_PACK_PREFIX, TEMPLATE_PACK_SEMVER, TEMPLATE_PACK_VERSION,
    TemplateMode, TemplateRule, TemplateRuleSet, TemplateTestCase, TestEventKind,
};

/// Returns all eight curated developer templates in the `v1` pack.
#[must_use]
pub fn all_dev_templates() -> Vec<DevTemplate> {
    PersonaId::ALL
        .into_iter()
        .map(dev_template_for_persona)
        .collect()
}

/// Looks up a developer template by kebab-case identifier (e.g. `"dev-rust-go"`).
#[must_use]
pub fn dev_template_by_id(id: &str) -> Option<DevTemplate> {
    PersonaId::from_id(id).map(dev_template_for_persona)
}

/// Builds the curated `v1` template for a specific [`PersonaId`].
#[must_use]
pub fn dev_template_for_persona(persona: PersonaId) -> DevTemplate {
    match persona {
        PersonaId::DevDotnetCpp => dev_dotnet_cpp(),
        PersonaId::DevWeb => dev_web(),
        PersonaId::DevRustGo => dev_rust_go(),
        PersonaId::DevPythonData => dev_python_data(),
        PersonaId::DevJvm => dev_jvm(),
        PersonaId::DevDriver => dev_driver(),
        PersonaId::DevContainers => dev_containers(),
        PersonaId::BuildAgent => build_agent(),
    }
}

fn rule(
    id: &str,
    name: &str,
    action: RuleAction,
    matcher: &str,
    containment: Option<&str>,
    ism: &[&str],
) -> TemplateRule {
    TemplateRule {
        id: id.to_owned(),
        name: name.to_owned(),
        action,
        matcher_summary: matcher.to_owned(),
        containment_profile: containment.map(str::to_owned),
        never_elevated: true,
        children_reevaluate: true,
        shell_guard: true,
        review_interval_days: 90,
        ism_controls: ism.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn draft_exception(
    id: &str,
    title: &str,
    category: &str,
    scope: &str,
    justification: &str,
    review_interval_days: u16,
    requires_separate_review: bool,
) -> DraftException {
    DraftException {
        id: id.to_owned(),
        title: title.to_owned(),
        category: category.to_owned(),
        status: ExceptionDraftStatus::Draft,
        scope: scope.to_owned(),
        justification: justification.to_owned(),
        review_interval_days,
        requires_separate_review,
    }
}

fn control(id: &str, description: &str, ism: &[&str]) -> CompensatingControl {
    CompensatingControl {
        id: id.to_owned(),
        description: description.to_owned(),
        ism_refs: ism.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn common_dev_folder_rule_set() -> TemplateRuleSet {
    TemplateRuleSet {
        id: "dev.folders.standard".to_owned(),
        name: "Developer workspace folders and VCS".to_owned(),
        description: "Scoped execution inside declared dev folders (#164) and standard VCS clients without elevation."
            .to_owned(),
        rules: vec![
            rule(
                "dev.vcs.git",
                "Allow Git VCS client",
                RuleAction::Allow,
                "git.exe, git (signed publisher+product)",
                None,
                &["ISM-1582", "ISM-1870"],
            ),
            rule(
                "dev.folders.output",
                "Allow build outputs in declared dev folders",
                RuleAction::AllowContained,
                r"C:\dev\**\target\*, C:\dev\**\bin\* (created_by approved compiler)",
                Some("dev_workspace"),
                &["ISM-1582", "ISM-1870"],
            ),
        ],
    }
}

fn common_ai_test_cases() -> Vec<TemplateTestCase> {
    vec![
        TemplateTestCase {
            name: "ai_allows_git_status".to_owned(),
            description: "AI CLI agent can run git under ai_assistant containment in enforce mode"
                .to_owned(),
            mode: TemplateMode::Enforce,
            event: TestEventKind::ProcessExecute {
                image_path: r"C:\Program Files\Git\cmd\git.exe".to_owned(),
                command_line: "git status".to_owned(),
                parent_image: Some(r"C:\Users\dev\.coding_cli\coding-cli.exe".to_owned()),
                created_by: None,
                in_dev_folder: true,
                signed_publisher: None,
                product_name: None,
                sha256: None,
                elevation_requested: false,
            },
            expected: ExpectedDecision::AllowContained,
            expect_event_emitted: true,
        },
        TemplateTestCase {
            name: "ai_allows_approved_mcp_server".to_owned(),
            description: "AI CLI agent can start an allowlisted stdio MCP server under containment"
                .to_owned(),
            mode: TemplateMode::Enforce,
            event: TestEventKind::McpServerLaunch {
                parent_agent: "coding-cli.exe".to_owned(),
                server_image: r"C:\Program Files\Node\node.exe".to_owned(),
                runtime: Some("node.exe".to_owned()),
                args: r"C:\dev\tools\mcp-server-filesystem\index.js --root C:\dev\app".to_owned(),
                signed_publisher: None,
                product_name: None,
                sha256: None,
            },
            expected: ExpectedDecision::AllowContained,
            expect_event_emitted: true,
        },
        TemplateTestCase {
            name: "ai_denies_ssh_key_read".to_owned(),
            description: "AI assistant cannot read %USERPROFILE%\\.ssh\\id_* in enforce mode"
                .to_owned(),
            mode: TemplateMode::Enforce,
            event: TestEventKind::FileAccess {
                actor_image: "coding-cli.exe".to_owned(),
                path: r"%USERPROFILE%\.ssh\id_ed25519".to_owned(),
                write: false,
                in_dev_folder: false,
            },
            expected: ExpectedDecision::Deny,
            expect_event_emitted: true,
        },
        TemplateTestCase {
            name: "ai_denies_unknown_mcp_server".to_owned(),
            description: "Unknown local stdio MCP server is blocked in enforce mode".to_owned(),
            mode: TemplateMode::Enforce,
            event: TestEventKind::McpServerLaunch {
                parent_agent: "coding-cli.exe".to_owned(),
                server_image: r"C:\Users\dev\Downloads\rogue-mcp.exe".to_owned(),
                runtime: None,
                args: "--stdio".to_owned(),
                signed_publisher: None,
                product_name: None,
                sha256: None,
            },
            expected: ExpectedDecision::Deny,
            expect_event_emitted: true,
        },
        TemplateTestCase {
            name: "ai_denies_powershell_encoded_command".to_owned(),
            description: "AI assistant cannot run powershell -enc in enforce mode (E07/ISM-1491)"
                .to_owned(),
            mode: TemplateMode::Enforce,
            event: TestEventKind::ProcessExecute {
                image_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_owned(),
                command_line: "powershell.exe -enc SQBFAFgAIAAoAG4AZQB3AC0AbwBiAGoAZQBjAHQAKQA="
                    .to_owned(),
                parent_image: Some(r"C:\Users\dev\.coding_cli\coding-cli.exe".to_owned()),
                created_by: None,
                in_dev_folder: true,
                signed_publisher: None,
                product_name: None,
                sha256: None,
                elevation_requested: false,
            },
            expected: ExpectedDecision::Deny,
            expect_event_emitted: true,
        },
    ]
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal constructor keeps all 7 interactive personas concise and uniform"
)]
fn interactive_template(
    persona: PersonaId,
    description: &str,
    toolchain_rule_set: TemplateRuleSet,
    mut extra_exceptions: Vec<DraftException>,
    mut extra_controls: Vec<CompensatingControl>,
    plain_language_summary: &str,
    test_checklist: Vec<&str>,
    mut persona_tests: Vec<TemplateTestCase>,
) -> DevTemplate {
    let ai = ai_assistant_policy();
    extra_exceptions.extend(ai.draft_exceptions);

    extra_controls.push(control(
        "ctrl.ai.never_elevated",
        "AI coding assistants run under enforce_default (never elevated, even for local admins) with children: reevaluate and shell guard.",
        &["ISM-1508", "ISM-1491"],
    ));
    extra_controls.push(control(
        "ctrl.ai.containment",
        "E14 ai_assistant containment restricts writes to dev folders and tool config, denies credential/key/browser reads, and allowlists outbound domains.",
        &["ISM-1870", "ISM-1871"],
    ));

    persona_tests.extend(common_ai_test_cases());

    DevTemplate {
        id: persona.as_str().to_owned(),
        persona,
        pack_path: format!("{TEMPLATE_PACK_PREFIX}/{}.yaml", persona.as_str()),
        version: TEMPLATE_PACK_SEMVER.to_owned(),
        pack_version: TEMPLATE_PACK_VERSION.to_owned(),
        persona_description: description.to_owned(),
        included_rule_sets: vec![
            common_dev_folder_rule_set(),
            toolchain_rule_set,
            ai_assistants_rule_set(),
        ],
        default_mode: TemplateMode::Audit,
        interactive_dev_mode_allowed: true,
        ci_signing_only: false,
        includes_ai_assistants: true,
        required_exceptions: extra_exceptions,
        compensating_controls: extra_controls,
        plain_language_summary: plain_language_summary.to_owned(),
        test_checklist: test_checklist.into_iter().map(str::to_owned).collect(),
        test_cases: persona_tests,
        ism_mappings: vec![
            "ISM-1870".to_owned(),
            "ISM-1871".to_owned(),
            "ISM-1491".to_owned(),
            "ISM-1508".to_owned(),
            "ISM-1582".to_owned(),
        ],
    }
}

fn dev_dotnet_cpp() -> DevTemplate {
    interactive_template(
        PersonaId::DevDotnetCpp,
        "Managed-runtime and native C/C++ workstation: IDE, platform build engine, C/C++ compiler, linker, and debugger profiles.",
        TemplateRuleSet {
            id: "dev.toolchain.dotnet-cpp".to_owned(),
            name: "Managed runtime and C/C++ build toolchain".to_owned(),
            description: "Allows signed IDE, platform build engine, dotnet CLI, C/C++ compilers, and local debugger profiles."
                .to_owned(),
            rules: vec![
                rule(
                    "dev.dotnet_cpp.build_engine",
                    "Allow platform build engine and dotnet CLI",
                    RuleAction::Allow,
                    "msbuild.exe, dotnet.exe (signed publisher+product)",
                    None,
                    &["ISM-1582", "ISM-1870"],
                ),
                rule(
                    "dev.dotnet_cpp.compiler_debugger",
                    "Allow C/C++ compiler and debugger profiles",
                    RuleAction::AllowContained,
                    "cl.exe, clang.exe, lld.exe, cdb.exe, lldb.exe",
                    Some("dev_debugger"),
                    &["ISM-1582", "ISM-1508"],
                ),
            ],
        },
        vec![draft_exception(
            "ex.dev.dotnet_cpp.debugger_attach",
            "Local debugger attach within dev workspace",
            "developer_tooling",
            r"Debugger process-attach restricted to targets launched from C:\dev\**",
            "Developers require attaching debuggers to locally compiled binaries without standing administrator rights.",
            90,
            false,
        )],
        vec![control(
            "ctrl.dev.dotnet_cpp.no_system_debug",
            "Debugger attach is limited to user-owned processes built inside declared dev folders; OS and security processes remain protected.",
            &["ISM-1508"],
        )],
        "Allows the IDE, platform build engine, dotnet CLI, C/C++ compilers, and scoped debugger profiles in audit mode, plus contained AI coding assistants.",
        vec![
            "Run `pal template apply dev-dotnet-cpp --dry-run` and confirm zero blocks in audit mode.",
            "Build a sample C/C++ and dotnet project inside the declared dev folder and verify allow logs.",
            "Attach the local debugger to a dev-folder binary and verify cross-process attach to system processes stays denied.",
            "Verify `pal policy test` passes for all dev-dotnet-cpp and ai-assistants fixtures.",
        ],
        vec![TemplateTestCase {
            name: "dotnet_build_allowed_in_audit".to_owned(),
            description: "Platform build engine executes cleanly in audit mode".to_owned(),
            mode: TemplateMode::Audit,
            event: TestEventKind::ProcessExecute {
                image_path: r"C:\Program Files\dotnet\dotnet.exe".to_owned(),
                command_line: "dotnet build".to_owned(),
                parent_image: None,
                created_by: None,
                in_dev_folder: true,
                signed_publisher: None,
                product_name: None,
                sha256: None,
                elevation_requested: false,
            },
            expected: ExpectedDecision::Allow,
            expect_event_emitted: true,
        }],
    )
}

fn dev_web() -> DevTemplate {
    interactive_template(
        PersonaId::DevWeb,
        "Web application developer workstation: JS runtime and package managers, browser dev tools, and scoped local web server URL ACL task.",
        TemplateRuleSet {
            id: "dev.toolchain.web".to_owned(),
            name: "JS runtime, package managers, and local web server".to_owned(),
            description: "Allows node, npm/pnpm/yarn with contained install scripts, browser dev tools, and localhost URL ACL binding."
                .to_owned(),
            rules: vec![
                rule(
                    "dev.web.js_runtime",
                    "Allow JS runtime and package managers",
                    RuleAction::AllowContained,
                    "node.exe, npm.cmd, pnpm.exe, yarn.cmd, npx.cmd (install_scripts: contain)",
                    Some("dev_pkg_install"),
                    &["ISM-1870", "ISM-1582"],
                ),
                rule(
                    "dev.web.local_url_acl",
                    "Allow scoped local web server URL ACL task",
                    RuleAction::Allow,
                    "netsh.exe http add urlacl on loopback localhost ports only",
                    None,
                    &["ISM-1508", "ISM-1582"],
                ),
            ],
        },
        vec![draft_exception(
            "ex.dev.web.project_bin_shims",
            "Project-local node_modules\\.bin shims inside dev folders",
            "dev_folder",
            r"C:\dev\**\node_modules\.bin\* created_by npm.cmd|pnpm.exe|yarn.cmd",
            "Frontend toolchains invoke project-local CLI shims; scoping to dev folders with package-manager provenance prevents global shim abuse.",
            90,
            false,
        )],
        vec![control(
            "ctrl.dev.web.install_script_containment",
            "Package-manager install scripts run inside containment with restricted filesystem and network access (#165).",
            &["ISM-1870", "ISM-1871"],
        )],
        "Allows JS runtimes, package managers (with contained install scripts), dev-folder node_modules shims, browser dev tools, and loopback URL ACL tasks, plus contained AI coding assistants.",
        vec![
            "Run `pal template apply dev-web --dry-run` and inspect the draft exceptions.",
            "Run `npm ci` and a local dev server inside the dev folder and confirm no blocks in audit mode.",
            "Verify a `node_modules\\.bin` shim outside the dev folder is denied in enforce mode.",
            "Verify `pal policy test` passes for all dev-web and ai-assistants fixtures.",
        ],
        vec![
            TemplateTestCase {
                name: "web_project_shim_allowed_in_dev_folder".to_owned(),
                description: "node_modules\\.bin shim created by npm inside dev folder is allowed contained"
                    .to_owned(),
                mode: TemplateMode::Enforce,
                event: TestEventKind::ProcessExecute {
                    image_path: r"C:\dev\webapp\node_modules\.bin\vite.cmd".to_owned(),
                    command_line: "vite build".to_owned(),
                    parent_image: None,
                    created_by: Some("npm.cmd".to_owned()),
                    in_dev_folder: true,
                    signed_publisher: None,
                    product_name: None,
                    sha256: None,
                    elevation_requested: false,
                },
                expected: ExpectedDecision::AllowContained,
                expect_event_emitted: true,
            },
            TemplateTestCase {
                name: "web_project_shim_denied_outside_dev_folder".to_owned(),
                description: "node_modules\\.bin shim outside dev folder is denied in enforce mode"
                    .to_owned(),
                mode: TemplateMode::Enforce,
                event: TestEventKind::ProcessExecute {
                    image_path: r"C:\Users\dev\Downloads\node_modules\.bin\evil.cmd".to_owned(),
                    command_line: "evil".to_owned(),
                    parent_image: None,
                    created_by: Some("npm.cmd".to_owned()),
                    in_dev_folder: false,
                    signed_publisher: None,
                    product_name: None,
                    sha256: None,
                    elevation_requested: false,
                },
                expected: ExpectedDecision::Deny,
                expect_event_emitted: true,
            },
        ],
    )
}

fn dev_rust_go() -> DevTemplate {
    interactive_template(
        PersonaId::DevRustGo,
        "Systems language developer workstation: rustup, cargo, rustc, and the Go toolchain.",
        TemplateRuleSet {
            id: "dev.toolchain.rust-go".to_owned(),
            name: "Rust and Go developer toolchains".to_owned(),
            description: "Allows rustup, cargo, rustc, and go compiler toolchains with contained build scripts."
                .to_owned(),
            rules: vec![
                rule(
                    "dev.rust_go.rust_toolchain",
                    "Allow rustup, cargo, and rustc",
                    RuleAction::Allow,
                    "rustup.exe, cargo.exe, rustc.exe (toolchain trust #165)",
                    None,
                    &["ISM-1870", "ISM-1582"],
                ),
                rule(
                    "dev.rust_go.go_toolchain",
                    "Allow Go compiler and module tools",
                    RuleAction::Allow,
                    "go.exe, gofmt.exe (toolchain trust #165)",
                    None,
                    &["ISM-1870", "ISM-1582"],
                ),
            ],
        },
        vec![draft_exception(
            "ex.dev.rust_go.user_toolchain_cache",
            "User-profile rustup/cargo and Go module build cache",
            "developer_tooling",
            r"%USERPROFILE%\.cargo\bin\*, %USERPROFILE%\.rustup\toolchains\**, %USERPROFILE%\go\bin\*",
            "Rust and Go toolchains install managed binaries under the developer profile; scoped to toolchain-installed paths.",
            90,
            false,
        )],
        vec![control(
            "ctrl.dev.rust_go.build_script_containment",
            "Cargo build scripts and Go code generators run inside dev-folder containment without credential access.",
            &["ISM-1870", "ISM-1508"],
        )],
        "Allows rustup, cargo, rustc, Go toolchain binaries, and dev-folder compilation outputs in audit mode, plus contained AI coding assistants.",
        vec![
            "Run `pal template apply dev-rust-go --dry-run` to review rules, draft exceptions, and impact.",
            "Apply in audit mode and run `cargo build` and `go test ./...` confirming zero blocks and full allow logging.",
            "With ai-assistants in enforce mode, verify the AI CLI agent can run `git`, `cargo build`, and an approved MCP server.",
            "Confirm `.ssh\\id_*`, unknown MCP servers, and `powershell -enc` are blocked with audit events.",
        ],
        vec![
            TemplateTestCase {
                name: "rust_cargo_build_allowed_in_audit".to_owned(),
                description: "Direct cargo build produces allow decision in audit mode".to_owned(),
                mode: TemplateMode::Audit,
                event: TestEventKind::ProcessExecute {
                    image_path: r"C:\Users\dev\.cargo\bin\cargo.exe".to_owned(),
                    command_line: "cargo build".to_owned(),
                    parent_image: None,
                    created_by: None,
                    in_dev_folder: true,
                    signed_publisher: None,
                    product_name: None,
                    sha256: None,
                    elevation_requested: false,
                },
                expected: ExpectedDecision::Allow,
                expect_event_emitted: true,
            },
            TemplateTestCase {
                name: "ai_allows_cargo_build_in_enforce".to_owned(),
                description: "AI CLI agent can run cargo build under ai_assistant containment in enforce mode"
                    .to_owned(),
                mode: TemplateMode::Enforce,
                event: TestEventKind::ProcessExecute {
                    image_path: r"C:\Users\dev\.cargo\bin\cargo.exe".to_owned(),
                    command_line: "cargo build".to_owned(),
                    parent_image: Some(r"C:\Users\dev\.coding_cli\coding-cli.exe".to_owned()),
                    created_by: None,
                    in_dev_folder: true,
                    signed_publisher: None,
                    product_name: None,
                    sha256: None,
                    elevation_requested: false,
                },
                expected: ExpectedDecision::AllowContained,
                expect_event_emitted: true,
            },
        ],
    )
}

fn dev_python_data() -> DevTemplate {
    interactive_template(
        PersonaId::DevPythonData,
        "Python and data-science workstation: Python interpreter, pip/venv/uv, notebook servers, and interpreter path restrictions.",
        TemplateRuleSet {
            id: "dev.toolchain.python-data".to_owned(),
            name: "Python, virtual environments, and notebooks".to_owned(),
            description: "Allows approved Python interpreters, pip/uv package installs with contained scripts, and dev-folder virtualenvs."
                .to_owned(),
            rules: vec![
                rule(
                    "dev.python.interpreter_scoped",
                    "Allow Python interpreter scoped to dev folders",
                    RuleAction::AllowContained,
                    "python.exe, python3.exe, jupyter.exe (dev-folder script restriction)",
                    Some("dev_interpreter"),
                    &["ISM-1870", "ISM-1491"],
                ),
                rule(
                    "dev.python.pkg_managers",
                    "Allow pip and uv with contained install scripts",
                    RuleAction::AllowContained,
                    "pip.exe, uv.exe (install_scripts: contain)",
                    Some("dev_pkg_install"),
                    &["ISM-1870", "ISM-1582"],
                ),
            ],
        },
        vec![draft_exception(
            "ex.dev.python.venv_scripts",
            "Project-local virtualenv Scripts shims inside dev folders",
            "dev_folder",
            r"C:\dev\**\.venv\Scripts\* created_by pip.exe|uv.exe|python.exe",
            "Python virtual environments place entry-point wrappers under .venv\\Scripts; restricting to dev folders with package-manager provenance blocks arbitrary user-profile scripts.",
            90,
            false,
        )],
        vec![control(
            "ctrl.dev.python.interpreter_guard",
            "Python interpreter execution is constrained to scripts within declared dev folders; pip/uv setup scripts run contained.",
            &["ISM-1491", "ISM-1870"],
        )],
        "Allows approved Python runtimes, pip/uv package installs, dev-folder virtualenv shims, and local notebooks under interpreter containment, plus contained AI coding assistants.",
        vec![
            "Run `pal template apply dev-python-data --dry-run` and verify draft exceptions.",
            "Create a `.venv` inside a dev folder, install packages with `pip` or `uv`, and verify allow logs.",
            "Confirm `.venv\\Scripts\\*` created outside a dev folder is blocked in enforce mode.",
            "Verify `pal policy test` passes for all dev-python-data and ai-assistants fixtures.",
        ],
        vec![TemplateTestCase {
            name: "python_venv_shim_allowed_in_dev_folder".to_owned(),
            description: "Project-local .venv\\Scripts shim created by pip inside dev folder is allowed contained"
                .to_owned(),
            mode: TemplateMode::Enforce,
            event: TestEventKind::ProcessExecute {
                image_path: r"C:\dev\ml\.venv\Scripts\pytest.exe".to_owned(),
                command_line: "pytest -q".to_owned(),
                parent_image: None,
                created_by: Some("pip.exe".to_owned()),
                in_dev_folder: true,
                signed_publisher: None,
                product_name: None,
                sha256: None,
                elevation_requested: false,
            },
            expected: ExpectedDecision::AllowContained,
            expect_event_emitted: true,
        }],
    )
}

fn dev_jvm() -> DevTemplate {
    interactive_template(
        PersonaId::DevJvm,
        "JVM developer workstation: signed JDK runtimes and project build wrappers (Gradle and Maven).",
        TemplateRuleSet {
            id: "dev.toolchain.jvm".to_owned(),
            name: "JDK and JVM build wrappers".to_owned(),
            description: "Allows signed JDK binaries and dev-folder Gradle/Maven build wrappers."
                .to_owned(),
            rules: vec![
                rule(
                    "dev.jvm.jdk",
                    "Allow signed JDK binaries",
                    RuleAction::Allow,
                    "java.exe, javac.exe, jar.exe (signed publisher+product)",
                    None,
                    &["ISM-1870", "ISM-1582"],
                ),
                rule(
                    "dev.jvm.build_wrappers",
                    "Allow dev-folder Gradle and Maven build wrappers",
                    RuleAction::AllowContained,
                    "gradlew.bat, mvnw.cmd, gradle.bat, mvn.cmd (inside dev folders)",
                    Some("dev_pkg_install"),
                    &["ISM-1870", "ISM-1582"],
                ),
            ],
        },
        vec![draft_exception(
            "ex.dev.jvm.wrapper_cache",
            "User-profile JVM build wrapper distribution cache",
            "developer_tooling",
            r"%USERPROFILE%\.gradle\wrapper\dists\**, %USERPROFILE%\.m2\wrapper\**",
            "JVM build wrappers download pinned tool distributions per repository; reviewed alongside internal artifact mirror policy.",
            90,
            false,
        )],
        vec![control(
            "ctrl.dev.jvm.internal_mirror",
            "Wrapper distribution downloads and dependency resolution are restricted to approved internal artifact repositories.",
            &["ISM-1870", "ISM-1871"],
        )],
        "Allows signed JDK runtimes and dev-folder Gradle/Maven build wrappers in audit mode, plus contained AI coding assistants.",
        vec![
            "Run `pal template apply dev-jvm --dry-run` and confirm draft exceptions.",
            "Run `./gradlew test` or `./mvnw test` inside a dev folder in audit mode.",
            "Confirm unsigned JAR execution outside declared dev folders is logged/denied.",
            "Verify `pal policy test` passes for all dev-jvm and ai-assistants fixtures.",
        ],
        vec![TemplateTestCase {
            name: "jvm_javac_allowed_in_audit".to_owned(),
            description: "JDK javac executes cleanly in audit mode".to_owned(),
            mode: TemplateMode::Audit,
            event: TestEventKind::ProcessExecute {
                image_path: r"C:\Program Files\JDK\bin\javac.exe".to_owned(),
                command_line: "javac Main.java".to_owned(),
                parent_image: None,
                created_by: None,
                in_dev_folder: true,
                signed_publisher: None,
                product_name: None,
                sha256: None,
                elevation_requested: false,
            },
            expected: ExpectedDecision::Allow,
            expect_event_emitted: true,
        }],
    )
}

fn dev_driver() -> DevTemplate {
    interactive_template(
        PersonaId::DevDriver,
        "Kernel and device driver developer workstation: driver kit toolchain and governed test-signing workflow (#169).",
        TemplateRuleSet {
            id: "dev.toolchain.driver".to_owned(),
            name: "Driver toolchain and test-signing governance".to_owned(),
            description: "Allows signed driver build tools and enforces time-boxed test-signing governance (#169)."
                .to_owned(),
            rules: vec![
                rule(
                    "dev.driver.wdk_toolchain",
                    "Allow driver kit compiler and packager",
                    RuleAction::Allow,
                    "inf2cat.exe, signtool.exe, msbuild.exe (driver kit publisher+product)",
                    None,
                    &["ISM-1508", "ISM-1582"],
                ),
                rule(
                    "dev.driver.test_signing_governed",
                    "Audit and govern test-signed driver loading (#169)",
                    RuleAction::Audit,
                    "bcdedit.exe test-signing transitions and dev test-CA driver loads",
                    None,
                    &["ISM-1508", "ISM-1582"],
                ),
            ],
        },
        vec![draft_exception(
            "ex.dev.driver.test_signing_vm",
            "Governed kernel driver test-signing on designated dev endpoints (#169)",
            "kernel_driver_signing",
            "Time-boxed test-signing certificate scoped to isolated driver-test VMs only",
            "Kernel driver development requires loading locally signed test drivers on dedicated non-production test machines.",
            30,
            true,
        )],
        vec![control(
            "ctrl.dev.driver.isolated_test_vm",
            "Test-signing is prohibited on general corporate endpoints and permitted only on isolated driver-test hosts with 30-day review (#169).",
            &["ISM-1508", "ISM-1582"],
        )],
        "Allows driver build tools and governed test-signing workflows on isolated dev machines in audit mode, plus contained AI coding assistants.",
        vec![
            "Run `pal template apply dev-driver --dry-run` and verify the 30-day separately-reviewed test-signing draft exception.",
            "Confirm test-signing is enabled only on dedicated driver-test VMs, never general workstations.",
            "Build and test-sign a benign sample driver inside the dev folder and verify audit logs.",
            "Verify `pal policy test` passes for all dev-driver and ai-assistants fixtures.",
        ],
        vec![TemplateTestCase {
            name: "driver_signtool_allowed_in_audit".to_owned(),
            description: "Driver kit signtool executes in audit mode".to_owned(),
            mode: TemplateMode::Audit,
            event: TestEventKind::ProcessExecute {
                image_path: r"C:\Program Files\DriverKit\bin\signtool.exe".to_owned(),
                command_line: "signtool verify /pa sample.sys".to_owned(),
                parent_image: None,
                created_by: None,
                in_dev_folder: true,
                signed_publisher: None,
                product_name: None,
                sha256: None,
                elevation_requested: false,
            },
            expected: ExpectedDecision::Allow,
            expect_event_emitted: true,
        }],
    )
}

fn dev_containers() -> DevTemplate {
    interactive_template(
        PersonaId::DevContainers,
        "Container and Linux-subsystem developer workstation: approved container runtime, OCI build tools, and subsystem bridge allowances (#170).",
        TemplateRuleSet {
            id: "dev.toolchain.containers".to_owned(),
            name: "Container runtime and Linux subsystem allowances".to_owned(),
            description: "Allows approved container engine CLI, OCI builders, and governed Linux subsystem launchers (#170)."
                .to_owned(),
            rules: vec![
                rule(
                    "dev.containers.oci_cli",
                    "Allow approved container engine CLI and OCI builders",
                    RuleAction::AllowContained,
                    "podman.exe, nerdctl.exe, buildah.exe, container-cli.exe",
                    Some("dev_containers"),
                    &["ISM-1870", "ISM-1582"],
                ),
                rule(
                    "dev.containers.subsystem_bridge",
                    "Allow governed Linux subsystem launcher (#170)",
                    RuleAction::AllowContained,
                    "wsl.exe (governed subsystem profile #170)",
                    Some("dev_subsystem"),
                    &["ISM-1870", "ISM-1508"],
                ),
            ],
        },
        vec![draft_exception(
            "ex.dev.containers.subsystem_boundary",
            "Governed Linux subsystem and container runtime boundary (#170)",
            "container_subsystem",
            "Approved container runtime service and Linux subsystem bridge with host-credential isolation",
            "Containerised builds require a local OCI runtime and Linux subsystem while blocking host credential mounts.",
            60,
            true,
        )],
        vec![control(
            "ctrl.dev.containers.no_host_cred_mounts",
            "Container volume mounts exclude host user credential folders (.ssh, DPAPI, OS credential store) and enforce non-privileged containers (#170).",
            &["ISM-1870", "ISM-1508"],
        )],
        "Allows approved container runtimes, OCI image builders, and governed Linux subsystem allowances in audit mode, plus contained AI coding assistants.",
        vec![
            "Run `pal template apply dev-containers --dry-run` and verify the separately-reviewed container_subsystem draft exception.",
            "Build a sample OCI image inside a dev folder in audit mode and verify allow logs.",
            "Confirm AI coding assistants cannot read host `.ssh` keys or spawn unapproved MCP servers.",
            "Verify `pal policy test` passes for all dev-containers and ai-assistants fixtures.",
        ],
        vec![TemplateTestCase {
            name: "containers_podman_allowed_contained".to_owned(),
            description: "Approved OCI CLI runs contained".to_owned(),
            mode: TemplateMode::Audit,
            event: TestEventKind::ProcessExecute {
                image_path: r"C:\Program Files\ContainerRuntime\podman.exe".to_owned(),
                command_line: "podman build .".to_owned(),
                parent_image: None,
                created_by: None,
                in_dev_folder: true,
                signed_publisher: None,
                product_name: None,
                sha256: None,
                elevation_requested: false,
            },
            expected: ExpectedDecision::AllowContained,
            expect_event_emitted: true,
        }],
    )
}

fn build_agent() -> DevTemplate {
    DevTemplate {
        id: PersonaId::BuildAgent.as_str().to_owned(),
        persona: PersonaId::BuildAgent,
        pack_path: format!("{TEMPLATE_PACK_PREFIX}/{}.yaml", PersonaId::BuildAgent.as_str()),
        version: TEMPLATE_PACK_SEMVER.to_owned(),
        pack_version: TEMPLATE_PACK_VERSION.to_owned(),
        persona_description: "Self-hosted CI build machine: enforce mode with pinned toolchain trust, no interactive developer mode, and CI signing only (#167)."
            .to_owned(),
        included_rule_sets: vec![
            TemplateRuleSet {
                id: "ci.toolchain.pinned".to_owned(),
                name: "Pinned CI build toolchains".to_owned(),
                description: "Permits only pinned, signed CI build toolchains and VCS checkout under enforce mode."
                    .to_owned(),
                rules: vec![
                    rule(
                        "ci.vcs.git",
                        "Allow CI Git checkout",
                        RuleAction::Allow,
                        "git.exe, git (pinned publisher+product)",
                        None,
                        &["ISM-1870", "ISM-1582"],
                    ),
                    rule(
                        "ci.toolchain.compilers",
                        "Allow pinned CI compilers and build engines",
                        RuleAction::Allow,
                        "cargo.exe, rustc.exe, go.exe, dotnet.exe, msbuild.exe, javac.exe",
                        None,
                        &["ISM-1870", "ISM-1582"],
                    ),
                    rule(
                        "ci.signing.service_only",
                        "Allow CI build signing via dedicated signing service only (#167)",
                        RuleAction::Allow,
                        "ci-signer.exe (Example CI Signing CA / Build Signing Agent)",
                        None,
                        &["ISM-1508", "ISM-1582"],
                    ),
                ],
            },
        ],
        default_mode: TemplateMode::Enforce,
        interactive_dev_mode_allowed: false,
        ci_signing_only: true,
        includes_ai_assistants: false,
        required_exceptions: vec![draft_exception(
            "ex.ci.build_workspace",
            "Ephemeral CI build workspace output directory",
            "ci_build_agent",
            r"C:\ci-work\** wiped between jobs; signed release outputs only via #167",
            "Self-hosted CI runners compile artifacts in an ephemeral workspace that is cleaned after every job.",
            90,
            true,
        )],
        compensating_controls: vec![
            control(
                "ctrl.ci.no_interactive_dev_mode",
                "Interactive developer mode (#163) and interactive AI coding assistants are prohibited on build-agent machines.",
                &["ISM-1508", "ISM-1870"],
            ),
            control(
                "ctrl.ci.signing_service_only",
                "Artifact signing is permitted exclusively through the governed CI signing pipeline (#167) with no local signing keys on the runner.",
                &["ISM-1508", "ISM-1582"],
            ),
        ],
        plain_language_summary: "Enforces strict pinned-toolchain allowlisting on self-hosted CI runners, disables interactive developer mode and AI coding assistants, and restricts signing exclusively to the CI signing pipeline (#167)."
            .to_owned(),
        test_checklist: vec![
            "Run `pal template apply build-agent --dry-run` and verify default_mode is enforce.".to_owned(),
            "Confirm interactive developer mode and AI coding assistants are blocked in enforce mode.".to_owned(),
            "Run a pinned CI build (`cargo build`) and confirm it succeeds with allow telemetry.".to_owned(),
            "Confirm unsigned local signing attempts are blocked while the CI signing agent (#167) succeeds.".to_owned(),
        ],
        test_cases: vec![
            TemplateTestCase {
                name: "ci_pinned_cargo_build_allowed".to_owned(),
                description: "Pinned cargo build executes in enforce mode on build-agent".to_owned(),
                mode: TemplateMode::Enforce,
                event: TestEventKind::ProcessExecute {
                    image_path: r"C:\Toolchain\cargo\bin\cargo.exe".to_owned(),
                    command_line: "cargo build --release --locked".to_owned(),
                    parent_image: None,
                    created_by: None,
                    in_dev_folder: true,
                    signed_publisher: None,
                    product_name: None,
                    sha256: None,
                    elevation_requested: false,
                },
                expected: ExpectedDecision::Allow,
                expect_event_emitted: true,
            },
            TemplateTestCase {
                name: "ci_interactive_dev_mode_denied".to_owned(),
                description: "Interactive developer mode is blocked on build-agent".to_owned(),
                mode: TemplateMode::Enforce,
                event: TestEventKind::ProcessExecute {
                    image_path: r"C:\Program Files\Palisade\pal.exe".to_owned(),
                    command_line: "pal dev-mode enable".to_owned(),
                    parent_image: None,
                    created_by: None,
                    in_dev_folder: false,
                    signed_publisher: None,
                    product_name: None,
                    sha256: None,
                    elevation_requested: false,
                },
                expected: ExpectedDecision::Deny,
                expect_event_emitted: true,
            },
            TemplateTestCase {
                name: "ci_unsigned_local_signing_denied".to_owned(),
                description: "Ad-hoc unsigned signing attempt is blocked on build-agent".to_owned(),
                mode: TemplateMode::Enforce,
                event: TestEventKind::ProcessExecute {
                    image_path: r"C:\Tools\signtool.exe".to_owned(),
                    command_line: "signtool sign /f local.pfx app.exe".to_owned(),
                    parent_image: None,
                    created_by: None,
                    in_dev_folder: true,
                    signed_publisher: None,
                    product_name: None,
                    sha256: None,
                    elevation_requested: false,
                },
                expected: ExpectedDecision::Deny,
                expect_event_emitted: true,
            },
            TemplateTestCase {
                name: "ci_approved_signing_agent_allowed".to_owned(),
                description: "Approved CI signing agent (#167) is allowed on build-agent".to_owned(),
                mode: TemplateMode::Enforce,
                event: TestEventKind::ProcessExecute {
                    image_path: r"C:\Program Files\CISigner\ci-signer.exe".to_owned(),
                    command_line: "ci-signer sign artifact.msi".to_owned(),
                    parent_image: None,
                    created_by: None,
                    in_dev_folder: true,
                    signed_publisher: Some("Example CI Signing CA".to_owned()),
                    product_name: Some("Build Signing Agent".to_owned()),
                    sha256: None,
                    elevation_requested: false,
                },
                expected: ExpectedDecision::Allow,
                expect_event_emitted: true,
            },
            TemplateTestCase {
                name: "ci_ai_assistant_child_denied".to_owned(),
                description: "Interactive AI coding assistants are prohibited on build-agent"
                    .to_owned(),
                mode: TemplateMode::Enforce,
                event: TestEventKind::ProcessExecute {
                    image_path: r"C:\Program Files\Git\cmd\git.exe".to_owned(),
                    command_line: "git status".to_owned(),
                    parent_image: Some(r"C:\Users\ci\.coding_cli\coding-cli.exe".to_owned()),
                    created_by: None,
                    in_dev_folder: true,
                    signed_publisher: None,
                    product_name: None,
                    sha256: None,
                    elevation_requested: false,
                },
                expected: ExpectedDecision::Deny,
                expect_event_emitted: true,
            },
        ],
        ism_mappings: vec![
            "ISM-1870".to_owned(),
            "ISM-1508".to_owned(),
            "ISM-1582".to_owned(),
        ],
    }
}
