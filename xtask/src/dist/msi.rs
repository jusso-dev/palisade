//! The Windows Installer package: fetches the pinned WiX toolset, builds
//! `Palisade-<version>-<arch>.msi` from `packaging/wix/` and validates it
//! with the standard ICE suite.
//!
//! WiX is pinned to [`WIX_VERSION`], downloaded once into `<target dir>/wix/` and
//! checked against [`WIX_SHA256`] before anything in it runs. It needs only
//! the .NET runtime, which the hosted Windows runners have. Version 5 is
//! the last major version under its plain open-source licence; later
//! versions ask every user to accept an additional licence agreement, which
//! CI must not accept on the maintainer's behalf (docs/packaging.md).
//!
//! The package uses standard MSI tables and an upgrade settings script: services,
//! service SIDs and ACLs are all standard Windows Installer 5 tables. The
//! custom actions set properties, and one runs the operating system's own
//! service-control tool to set the recovery actions, which the installer's
//! failure-actions table cannot set (docs/packaging.md#installer-package).

use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest as _, Sha256};

use super::os_ids;
use super::version::Version;
use super::{Target, hex};

/// The pinned WiX toolset version.
pub const WIX_VERSION: &str = "5.0.2";
/// SHA-256 of `wix.5.0.2.nupkg` from the package registry.
pub const WIX_SHA256: &str = "f30ef0c74e2a986126539c5780be93ac24e8136eaf723b1937b26272703ae173";
/// Where the package is downloaded from.
pub fn wix_url() -> String {
    format!("https://api.nuget.org/v3-flatcontainer/wix/{WIX_VERSION}/wix.{WIX_VERSION}.nupkg")
}

/// The WiX sources, relative to the repository root.
pub const SOURCES: &[&str] = &["packaging/wix/Palisade.wxs", "packaging/wix/UI.wxs"];
/// The install, upgrade and removal checks CI runs on the package.
#[cfg(test)]
const SMOKE_TEST: &str = "packaging/wix/smoke-test.ps1";
/// The licence text the installer shows.
pub const LICENSE_RTF: &str = "packaging/wix/License.rtf";

/// The public properties the package accepts on the `msiexec` command line,
/// with what each one does. `docs/packaging.md` documents the same list,
/// and a test keeps the two and `Palisade.wxs` in step.
pub const PUBLIC_PROPERTIES: &[(&str, &str)] = &[
    ("SERVER_URL", "HTTPS base URL of the management server"),
    (
        "CA_PIN",
        "pin of the server's root CA, sha256/ and 64 hex digits; needed to enrol",
    ),
    (
        "ENROLL_TOKEN",
        "enrolment token; hidden from installer logs",
    ),
    ("GROUP_KEY", "policy group to join at enrolment"),
    ("PROXY", "proxy for agent traffic"),
    (
        "PROXYUSER",
        "proxy username; hidden from installer logs and DPAPI-protected with PROXYPASS",
    ),
    (
        "PROXYPASS",
        "proxy password; hidden from installer logs and DPAPI-protected",
    ),
    (
        "MODE",
        "initial mode: audit (default), monitor, learning, enforce or disabled",
    ),
    (
        "INITIALMODE",
        "initial enrolment mode behaviour: audit (default) or inherit",
    ),
    ("NO_TRAY", "1: do not start the user notifier at sign-in"),
    ("SKIP_ENROLL", "1: offline install, no server"),
    (
        "GOLDENIMAGE",
        "1: seal the template image at install without enrolling",
    ),
    (
        "KEEPDATA",
        "1: preserve %ProgramData%\\Palisade on uninstall",
    ),
    (
        "ALLOWDOWNGRADE",
        "1: permit downgrade when accompanied by a verified signed downgrade UNLOCK_TOKEN",
    ),
    (
        "CONFIGFILE",
        "path to a signature-verified bootstrap agent.toml envelope",
    ),
    (
        "POLICY_BUNDLE",
        "path to a signed offline policy bundle activated before service startup",
    ),
    ("TAGS", "comma-separated key=value device tags"),
    (
        "RELAYS",
        "ordered comma-separated list of https:// relay URLs",
    ),
    (
        "TELEMETRYLEVEL",
        "telemetry verbosity: full, standard (default) or minimal",
    ),
    (
        "LOGLEVEL",
        "initial log level: error, warn, info, debug or trace",
    ),
    (
        "ALLOWCUSTOMDIR",
        "1: allow overriding the install directory via INSTALLDIR",
    ),
    (
        "INSTALLDIR",
        "custom install directory; refused unless ALLOWCUSTOMDIR=1",
    ),
    (
        "PALISADE_ENABLE_PPL",
        "0 (default) or 1: ask for protected process light; only an agent built with the ppl feature honours it (ADR 0021)",
    ),
    (
        "UNLOCK_TOKEN",
        "break-glass unlock token, needed to upgrade, downgrade, repair or remove an enrolled agent (#222, #57); hidden from installer logs",
    ),
    (
        "ALLOW_UNINSTALL",
        "another name for UNLOCK_TOKEN; hidden from installer logs",
    ),
    (
        "ADD_TO_PATH",
        "1: add the install folder (pal.exe) to the system PATH",
    ),
];

/// Properties the installer must never write to its log.
pub const HIDDEN_PROPERTIES: &[&str] = &[
    "ENROLL_TOKEN",
    "PROXYUSER",
    "PROXYPASS",
    "UNLOCK_TOKEN",
    "ALLOW_UNINSTALL",
];

/// The values `MODE` accepts: the snake_case names of `palisade_core::Mode`.
pub const MODES: &[&str] = &["disabled", "monitor", "audit", "learning", "enforce"];

/// The values `TELEMETRYLEVEL` accepts.
pub const TELEMETRY_LEVELS: &[&str] = &["full", "standard", "minimal"];

/// The values `INITIALMODE` accepts.
pub const INITIAL_MODES: &[&str] = &["audit", "inherit"];

/// The values `LOGLEVEL` accepts.
pub const LOG_LEVELS: &[&str] = &["error", "warn", "info", "debug", "trace"];

/// The registry key the package writes its settings to, under `HKLM`, and
/// the service name `palisade-agent` registers with. A test checks both
/// against `Palisade.wxs` and the agent.
#[cfg(test)]
const SETTINGS_KEY: &str = r"SOFTWARE\Palisade\Agent";
#[cfg(test)]
const SERVICE_NAME: &str = "PalisadeAgent";
/// The watchdog service's name: the owner's decision on #56 and #220.
#[cfg(test)]
const WATCHDOG_SERVICE_NAME: &str = "PalisadeWatchdog";
/// The recovery actions of both services: restart after 1, 5 and 30
/// seconds (the owner's decision on #56 and #220), reset after a day.
#[cfg(test)]
const RECOVERY_ACTIONS: &str = "reset= 86400 actions= restart/1000/restart/5000/restart/30000";

/// One upgrade code per architecture, the same for every version, so a
/// newer package of the same architecture replaces an older one.
pub const fn upgrade_code(target: Target) -> &'static str {
    match target {
        Target::WindowsArm64 => "06ECC7D9-0C25-4082-91E3-084C9E576B52",
        _ => "A6722ABB-D54B-4029-811E-2B651EECD0C7",
    }
}

/// The WiX `-arch` value.
const fn wix_arch(target: Target) -> &'static str {
    match target {
        Target::WindowsArm64 => "arm64",
        _ => "x64",
    }
}

/// The package file name.
pub fn file_name(target: Target, version: &Version) -> String {
    format!("Palisade-{version}-{}.msi", target.arch())
}

/// What [`build`] packages.
pub struct Inputs<'a> {
    pub target: Target,
    pub version: &'a Version,
    /// The folder with the three executables.
    pub bin_dir: &'a Path,
    pub out_dir: &'a Path,
    /// Cargo's target directory, for the WiX download and work files.
    pub target_dir: &'a Path,
}

/// The `-d` preprocessor variables for `wix build`.
pub fn defines(root: &Path, inputs: &Inputs<'_>) -> Result<Vec<(String, String)>, String> {
    Ok(vec![
        ("MsiVersion".to_owned(), inputs.version.msi()?),
        ("SemVer".to_owned(), inputs.version.to_string()),
        (
            "UpgradeCode".to_owned(),
            upgrade_code(inputs.target).to_owned(),
        ),
        ("BinDir".to_owned(), inputs.bin_dir.display().to_string()),
        ("RepoRoot".to_owned(), root.display().to_string()),
        (
            "LicenseRtf".to_owned(),
            root.join(LICENSE_RTF).display().to_string(),
        ),
        ("RunKey".to_owned(), os_ids::RUN_KEY.to_owned()),
        ("OsVersionKey".to_owned(), os_ids::OS_VERSION_KEY.to_owned()),
        (
            "Watchdog".to_owned(),
            if ships_watchdog(super::WINDOWS_BINARIES) {
                "yes"
            } else {
                "no"
            }
            .to_owned(),
        ),
    ])
}

/// The watchdog service's executable (#56, #220), without `.exe`.
pub const WATCHDOG_BIN: &str = "palisade-watchdog";

/// Whether `binaries` include the watchdog. The package registers the
/// `PalisadeWatchdog` service only then, so it never registers a service
/// whose executable it does not install.
pub fn ships_watchdog(binaries: &[super::Binary]) -> bool {
    binaries.iter().any(|b| b.bin == WATCHDOG_BIN)
}

/// Problems with the package sources that WiX would not catch: a public
/// property that is not declared `Secure` (so it would not reach the
/// installation), a secret that is not `Hidden` (so it would be logged),
/// or a `MODE` value the sources do not accept.
pub fn check_sources(wxs: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for (name, _) in PUBLIC_PROPERTIES {
        let decl = if HIDDEN_PROPERTIES.contains(name) {
            format!(r#"<Property Id="{name}" Secure="yes" Hidden="yes" />"#)
        } else {
            format!(r#"<Property Id="{name}" Secure="yes" />"#)
        };
        if !wxs.contains(&decl) {
            problems.push(format!("{}: must declare {decl}", SOURCES[0]));
        }
    }
    if wxs.matches("Hidden=\"yes\"").count() != HIDDEN_PROPERTIES.len() {
        problems.push(format!(
            "{}: exactly {} must be Hidden",
            SOURCES[0],
            HIDDEN_PROPERTIES.join(", ")
        ));
    }
    for mode in MODES {
        if !wxs.contains(&format!("MODE = &quot;{mode}&quot;")) {
            problems.push(format!("{}: the MODE check must accept {mode}", SOURCES[0]));
        }
    }
    for level in TELEMETRY_LEVELS {
        if !wxs.contains(&format!("TELEMETRYLEVEL = &quot;{level}&quot;")) {
            problems.push(format!(
                "{}: the TELEMETRYLEVEL check must accept {level}",
                SOURCES[0]
            ));
        }
    }
    for initial in INITIAL_MODES {
        if !wxs.contains(&format!("INITIALMODE = &quot;{initial}&quot;")) {
            problems.push(format!(
                "{}: the INITIALMODE check must accept {initial}",
                SOURCES[0]
            ));
        }
    }
    for level in LOG_LEVELS {
        if !wxs.contains(&format!("LOGLEVEL = &quot;{level}&quot;")) {
            problems.push(format!(
                "{}: the LOGLEVEL check must accept {level}",
                SOURCES[0]
            ));
        }
    }
    for value in ["0", "1"] {
        if !wxs.contains(&format!("PALISADE_ENABLE_PPL = &quot;{value}&quot;")) {
            problems.push(format!(
                "{}: the PALISADE_ENABLE_PPL check must accept {value}",
                SOURCES[0]
            ));
        }
    }
    if !wxs.contains(r#"Name="EnablePpl" Type="string" Value="1""#)
        || wxs.contains(r#"Name="EnablePpl" Type="string" Value="[PALISADE_ENABLE_PPL]""#)
    {
        problems.push(format!(
            "{}: PALISADE_ENABLE_PPL is stored only as a literal 1, never copied through",
            SOURCES[0]
        ));
    }
    for action in script_actions_before_removal(wxs) {
        problems.push(format!(
            "{}: {action} writes the install script before RemoveExistingProducts, which fails \
             every major upgrade that runs it with error 2613; make it immediate or move it",
            SOURCES[0]
        ));
    }
    problems
}

/// Custom actions scheduled `Before="RemoveExistingProducts"` that write
/// the install script (deferred, rollback or commit). The old version is
/// removed right after `InstallInitialize` (`afterInstallInitialize`), and
/// Windows Installer refuses a script action before it with error 2613;
/// WiX only warns (ICE63), so an upgrade that runs one fails at install
/// time, with exit code 1603.
pub fn script_actions_before_removal(wxs: &str) -> Vec<String> {
    let attr = |tag: &str, name: &str| -> Option<String> {
        let start = tag.find(&format!(" {name}=\""))? + name.len() + 3;
        let len = tag[start..].find('"')?;
        Some(tag[start..start + len].to_owned())
    };
    let tags = |element: &str| -> Vec<String> {
        wxs.split(&format!("<{element} "))
            .skip(1)
            .filter_map(|rest| rest.split_once('>').map(|(tag, _)| format!(" {tag}")))
            .collect()
    };
    let definitions = tags("CustomAction");
    tags("Custom")
        .iter()
        .filter(|t| attr(t, "Before").as_deref() == Some("RemoveExistingProducts"))
        .filter_map(|t| attr(t, "Action"))
        .filter(|id| {
            definitions
                .iter()
                .find(|d| attr(d, "Id").as_deref() == Some(id.as_str()))
                .and_then(|d| attr(d, "Execute"))
                .is_some_and(|e| matches!(e.as_str(), "deferred" | "rollback" | "commit"))
        })
        .collect()
}

/// The tools the package build runs: the .NET runtime that runs WiX (the
/// pinned WiX itself is downloaded and checked by [`build`]).
pub const TOOLS: &[crate::tools::Tool] = &[crate::tools::DOTNET];

/// Builds and validates the package. Returns its path.
pub fn build(root: &Path, inputs: &Inputs<'_>) -> Result<PathBuf, String> {
    let wxs = std::fs::read_to_string(root.join(SOURCES[0]))
        .map_err(|e| format!("cannot read {}: {e}", SOURCES[0]))?;
    let problems = check_sources(&wxs);
    if !problems.is_empty() {
        return Err(problems.join("\n"));
    }
    let wix = ensure_wix(inputs.target_dir)?;
    let work = inputs
        .target_dir
        .join(inputs.target.triple())
        .join("wix-work");
    std::fs::create_dir_all(&work).map_err(|e| format!("cannot create {}: {e}", work.display()))?;
    let msi = inputs
        .out_dir
        .join(file_name(inputs.target, inputs.version));
    let pdb = work.join("Palisade.wixpdb");

    let mut command = dotnet(&wix);
    command
        .arg("build")
        .args(["-arch", wix_arch(inputs.target)])
        .arg("-intermediatefolder")
        .arg(&work)
        .arg("-pdb")
        .arg(&pdb)
        .arg("-o")
        .arg(&msi);
    for (name, value) in defines(root, inputs)? {
        command.arg("-d").arg(format!("{name}={value}"));
    }
    for source in SOURCES {
        command.arg(root.join(source));
    }
    run(command, "wix build")?;

    // The standard ICE suite; any error fails the build.
    let mut validate = dotnet(&wix);
    validate
        .args(["msi", "validate", "-intermediatefolder"])
        .arg(&work)
        .arg("-pdb")
        .arg(&pdb)
        .arg(&msi);
    run(validate, "wix msi validate")?;
    println!("dist: {} built and passed ICE validation", msi.display());
    Ok(msi)
}

fn dotnet(wix_dll: &Path) -> Command {
    let mut command = Command::new("dotnet");
    command
        .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
        .env("DOTNET_NOLOGO", "1")
        .arg(wix_dll);
    command
}

fn run(mut command: Command, what: &str) -> Result<(), String> {
    let status = command
        .status()
        .map_err(|e| format!("cannot run {what} (is the .NET runtime installed?): {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{what} failed"))
    }
}

/// The path of `wix.dll` in the pinned toolset, downloading and verifying
/// it first if needed.
pub(crate) fn ensure_wix(target_dir: &Path) -> Result<PathBuf, String> {
    let dir = target_dir.join("wix").join(WIX_VERSION);
    let dll = dir.join("tools").join("net6.0").join("any").join("wix.dll");
    let stamp = dir.join(".verified");
    if dll.is_file() && std::fs::read_to_string(&stamp).is_ok_and(|s| s.trim() == WIX_SHA256) {
        return Ok(dll);
    }
    if dir.exists() {
        std::fs::remove_dir_all(&dir)
            .map_err(|e| format!("cannot clear {}: {e}", dir.display()))?;
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let package = dir.with_file_name(format!("wix-{WIX_VERSION}.nupkg"));
    println!("dist: downloading WiX {WIX_VERSION}");
    let system = windows_tool_dir();
    run(
        {
            let mut c = Command::new(system.join("curl.exe"));
            c.args([
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--proto",
                "=https",
                "--output",
            ])
            .arg(&package)
            .arg(wix_url());
            c
        },
        "curl",
    )?;
    let data =
        std::fs::read(&package).map_err(|e| format!("cannot read {}: {e}", package.display()))?;
    let digest = hex(&Sha256::digest(&data));
    if digest != WIX_SHA256 {
        let _ = std::fs::remove_file(&package);
        return Err(format!(
            "the WiX {WIX_VERSION} package has SHA-256 {digest}, expected {WIX_SHA256}; not using it"
        ));
    }
    // The package is a ZIP archive; the system tar reads it.
    run(
        {
            let mut c = Command::new(system.join("tar.exe"));
            c.arg("-xf").arg(&package).arg("-C").arg(&dir);
            c
        },
        "tar",
    )?;
    let _ = std::fs::remove_file(&package);
    if !dll.is_file() {
        return Err(format!("{} is missing from the WiX package", dll.display()));
    }
    std::fs::write(&stamp, WIX_SHA256)
        .map_err(|e| format!("cannot write {}: {e}", stamp.display()))?;
    Ok(dll)
}

/// `%SystemRoot%\System32`, where Windows ships `curl.exe` and `tar.exe`.
/// Named in full so another `curl` or `tar` on `PATH` is never used.
fn windows_tool_dir() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join("System32")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
    }

    fn source(name: &str) -> String {
        std::fs::read_to_string(repo().join(name)).unwrap()
    }

    #[test]
    fn every_public_property_is_declared_secure() {
        let wxs = source(SOURCES[0]);
        for (name, _) in PUBLIC_PROPERTIES {
            let hidden = HIDDEN_PROPERTIES.contains(name);
            let decl = if hidden {
                format!(r#"<Property Id="{name}" Secure="yes" Hidden="yes" />"#)
            } else {
                format!(r#"<Property Id="{name}" Secure="yes" />"#)
            };
            assert!(wxs.contains(&decl), "Palisade.wxs must declare: {decl}");
        }
        assert_eq!(
            wxs.matches("Hidden=\"yes\"").count(),
            HIDDEN_PROPERTIES.len()
        );
    }

    #[test]
    fn docs_list_every_public_property() {
        let docs = source("docs/packaging.md");
        for (name, _) in PUBLIC_PROPERTIES {
            assert!(
                docs.contains(&format!("| `{name}` |")),
                "docs/packaging.md: {name}"
            );
        }
    }

    #[test]
    fn mode_values_are_the_core_mode_names() {
        let core = source("crates/palisade-core/src/mode.rs");
        let body = core
            .split("pub enum Mode {")
            .nth(1)
            .unwrap()
            .split('}')
            .next()
            .unwrap();
        let variants: Vec<String> = body
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("///") && !l.is_empty())
            .map(|l| l.trim_end_matches(',').to_ascii_lowercase())
            .collect();
        assert_eq!(variants, MODES);
        let wxs = source(SOURCES[0]);
        for mode in MODES {
            assert!(
                wxs.contains(&format!("MODE = &quot;{mode}&quot;")),
                "{mode}"
            );
        }
    }

    /// A verbose installer log records every registry value, file and
    /// command line the package writes, hidden or not, so the secrets must
    /// not be used anywhere but in their declaration.
    ///
    /// The one exception is the enrolment token's hand-over to the agent:
    /// a deferred custom action whose target is hidden from the log, which
    /// runs the installed agent as SYSTEM and nothing else.
    #[test]
    fn hidden_properties_are_never_written_or_copied() {
        let wxs = source(SOURCES[0]);
        let stash = r#"<CustomAction Id="StashEnrollToken" Directory="INSTALLFOLDER" Execute="deferred" Impersonate="no" Return="check" HideTarget="yes"
                  ExeCommand="&quot;[INSTALLFOLDER]palisade-agent.exe&quot; --stash-enroll-token=[ENROLL_TOKEN]" />"#;
        let stash_proxy = r#"<CustomAction Id="StashProxyAuth" Directory="INSTALLFOLDER" Execute="deferred" Impersonate="no" Return="check" HideTarget="yes"
                  ExeCommand="&quot;[INSTALLFOLDER]palisade-agent.exe&quot; &quot;--stash-proxy-auth=[PROXYUSER]:[PROXYPASS]&quot;" />"#;
        assert_eq!(wxs.matches(stash).count(), 1, "the token hand-over");
        assert_eq!(
            wxs.matches(stash_proxy).count(),
            1,
            "the proxy auth hand-over"
        );
        // Conditions are never logged with the secret values.
        let condition = r#"Condition="ENROLL_TOKEN AND NOT (REMOVE ~= &quot;ALL&quot;)""#;
        let proxy_condition =
            r#"Condition="(PROXYUSER OR PROXYPASS) AND NOT (REMOVE ~= &quot;ALL&quot;)""#;
        assert_eq!(wxs.matches(condition).count(), 1);
        assert_eq!(wxs.matches(proxy_condition).count(), 1);
        // The unlock token (#222, #57) is handed to the installed agent the same
        // way: with its target hidden. ALLOW_UNINSTALL only feeds UNLOCK_TOKEN,
        // through a property-to-property copy that logs neither value, and the
        // conditions name it without its value.
        let unlock_uninstall = r#"<CustomAction Id="UnlockForUninstall" Directory="INSTALLFOLDER" Execute="deferred" Impersonate="no" Return="check" HideTarget="yes"
                  ExeCommand="&quot;[INSTALLFOLDER]palisade-agent.exe&quot; --unlock-uninstall=[UNLOCK_TOKEN]" />"#;
        let unlock_downgrade = r#"<CustomAction Id="AuthorizeDowngrade" Directory="INSTALLFOLDER" Execute="immediate" Return="check" HideTarget="yes"
                  ExeCommand="&quot;[INSTALLFOLDER]palisade-agent.exe&quot; --unlock-downgrade=[UNLOCK_TOKEN]" />"#;
        let unlock_upgrade = r#"<CustomAction Id="UnlockForUpgrade" Directory="INSTALLFOLDER" Execute="immediate" Return="ignore" HideTarget="yes"
                  ExeCommand="&quot;[INSTALLFOLDER]palisade-agent.exe&quot; --unlock-stop=[UNLOCK_TOKEN]" />"#;
        let alias = r#"<SetProperty Action="UnlockTokenFromAllowUninstall" Id="UNLOCK_TOKEN" Value="[ALLOW_UNINSTALL]" After="AppSearch" Sequence="execute" Condition="NOT UNLOCK_TOKEN AND ALLOW_UNINSTALL" />"#;
        let upgrade_condition = r#"Condition="NOT Keep_PALISADE_DATA_DIR AND UNLOCK_TOKEN AND NOT (REMOVE ~= &quot;ALL&quot;) AND NOT PALISADE_DOWNGRADE_DETECTED AND (Installed OR WIX_UPGRADE_DETECTED)""#;
        let custom_store_condition = r#"Condition="Keep_PALISADE_DATA_DIR AND NOT PALISADE_RECOVERY AND NOT (REMOVE ~= &quot;ALL&quot;) AND (((Installed OR WIX_UPGRADE_DETECTED) AND UNLOCK_TOKEN AND NOT PALISADE_DOWNGRADE_DETECTED) OR (PALISADE_DOWNGRADE_DETECTED AND ALLOWDOWNGRADE = &quot;1&quot;))""#;
        for (what, text) in [
            ("UnlockForUninstall", unlock_uninstall),
            ("AuthorizeDowngrade", unlock_downgrade),
            ("UnlockForUpgrade", unlock_upgrade),
            ("the ALLOW_UNINSTALL alias", alias),
            ("the upgrade unlock condition", upgrade_condition),
            ("the custom store unlock condition", custom_store_condition),
        ] {
            assert_eq!(wxs.matches(text).count(), 1, "{what}");
        }
        let mut rest = wxs
            .replace(stash, "")
            .replace(stash_proxy, "")
            .replace(condition, "")
            .replace(proxy_condition, "");
        for text in [
            unlock_uninstall,
            unlock_downgrade,
            unlock_upgrade,
            alias,
            upgrade_condition,
            custom_store_condition,
        ] {
            rest = rest.replace(text, "");
        }
        // What is left is the declaration, plus the comments (never logged).
        let rest = rest
            .split("<!--")
            .map(|chunk| chunk.split_once("-->").map_or(chunk, |(_, after)| after))
            .collect::<String>();
        for name in HIDDEN_PROPERTIES {
            assert_eq!(
                rest.matches(name).count(),
                1,
                "{name} must only be declared"
            );
        }
        // The flags are the agent's, and only these six hand-overs hide their
        // target.
        let agent = source("crates/palisade-agent/src/cli.rs");
        assert!(agent.contains(r#"const STASH_FLAG: &str = "--stash-enroll-token";"#));
        assert!(agent.contains(r#"const STASH_PROXY_FLAG: &str = "--stash-proxy-auth";"#));
        assert!(agent.contains("--unlock-uninstall"));
        assert!(agent.contains("--unlock-downgrade"));
        assert!(agent.contains("--unlock-stop"));
        assert_eq!(wxs.matches("HideTarget=").count(), 6);
    }

    #[test]
    fn issue_57_hooks_and_hardened_acls_are_wired() {
        let wxs = source(SOURCES[0]);
        // Default logging without extra-debug 'x' so hidden properties stay masked.
        assert!(wxs.contains(r#"<Property Id="MsiLogging" Value="voicewarmup" />"#));
        // Golden image seal, signed config import, offline policy staging.
        assert!(wxs.contains(r#"Id="SealGoldenImage""#));
        assert!(wxs.contains("--seal-image"));
        assert!(wxs.contains(r#"Id="ImportBootstrapConfig""#));
        assert!(wxs.contains("--import-config"));
        assert!(wxs.contains(r#"Id="StageOfflinePolicy""#));
        assert!(wxs.contains("--policy-import"));
        // Best-effort deregistration + KEEPDATA-gated data purge on uninstall.
        assert!(wxs.contains(r#"Id="DeregisterOnUninstall""#));
        assert!(wxs.contains("--deregister-uninstall"));
        assert!(wxs.contains(r#"Id="PurgeDataOnUninstall""#));
        assert!(wxs.contains("--purge-data"));
        assert!(wxs.contains(r#"NOT (KEEPDATA = &quot;1&quot;)"#));
        // Downgrade detection + signed downgrade gate.
        assert!(wxs.contains(r#"Property="PALISADE_DOWNGRADE_DETECTED""#));
        assert!(wxs.contains(r#"Id="PreventDowngrade""#));
        assert!(wxs.contains(r#"Id="AuthorizeDowngrade""#));
        // Custom install directory gate + hardened SYSTEM/Administrators ACL.
        assert!(wxs.contains(r#"Id="CheckCustomDir""#));
        assert!(wxs.contains(r#"Action="SetCustomInstallFolder""#));
        assert!(wxs.contains(
            r#"<PermissionEx Sddl="O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)" />"#
        ));
    }

    /// The lines of a PowerShell script that wrap `MsiQuery` in `@()`.
    fn nested_msi_queries(script: &str) -> Vec<usize> {
        script
            .lines()
            .enumerate()
            .filter(|(_, l)| {
                l.match_indices("@(")
                    .any(|(i, _)| l[i + 2..].trim_start().starts_with("MsiQuery"))
            })
            .map(|(n, _)| n + 1)
            .collect()
    }

    #[test]
    fn the_smoke_test_never_nests_msi_query_rows() {
        // `MsiQuery` returns its rows as one array (`, $rows`); `@()` around
        // it nests that array, so a filter sees one array instead of the
        // rows, and an index gives the array (#434, and again in #452).
        assert_eq!(nested_msi_queries(&source(SMOKE_TEST)), Vec::<usize>::new());
        assert_eq!(
            nested_msi_queries("$a = MsiQuery $m 'q'\n$b = @( MsiQuery $m 'q')\n$c = @($a)\n"),
            [2]
        );
    }

    #[test]
    fn nothing_writes_the_install_script_before_the_old_version_is_removed() {
        let wxs = source(SOURCES[0]);
        assert!(wxs.contains(r#"Schedule="afterInstallInitialize""#));
        assert_eq!(script_actions_before_removal(&wxs), Vec::<String>::new());
        assert!(check_sources(&wxs).is_empty(), "{:?}", check_sources(&wxs));
        // The shape that failed every upgrade given UNLOCK_TOKEN (#452).
        let bad = r#"<CustomAction Id="Unlock" Directory="D" Execute="deferred" Impersonate="no" ExeCommand="x" />
            <CustomAction Id="Fine" Directory="D" Execute="immediate" ExeCommand="x" />
            <CustomAction Id="Late" Directory="D" Execute="commit" ExeCommand="x" />
            <InstallExecuteSequence>
              <Custom Action="Unlock" Before="RemoveExistingProducts" Condition="A" />
              <Custom Action="Fine" Before="RemoveExistingProducts" />
              <Custom Action="Late" After="RemoveExistingProducts" />
            </InstallExecuteSequence>"#;
        assert_eq!(
            script_actions_before_removal(bad),
            vec!["Unlock".to_owned()]
        );
        assert!(
            check_sources(bad)
                .iter()
                .any(|p| p.contains("Unlock writes the install script"))
        );
    }

    #[test]
    fn service_and_settings_names_match_the_agent() {
        let wxs = source(SOURCES[0]);
        assert!(wxs.contains(&format!(r#"<ServiceInstall Name="{SERVICE_NAME}""#)));
        assert!(wxs.contains(&format!(r#"<ServiceControl Name="{SERVICE_NAME}""#)));
        let agent = source("crates/palisade-agent/src/service.rs");
        assert!(agent.contains(&format!(
            r#"pub const SERVICE_NAME: &str = "{SERVICE_NAME}";"#
        )));
        let key = format!(r#"Key="{SETTINGS_KEY}""#);
        assert!(wxs.matches(&key).count() >= 10, "{key}");
        let cli = source("crates/palisade-agent/src/cli.rs");
        assert!(
            cli.contains("--service"),
            "the service is registered with --service"
        );
        assert!(wxs.contains(r#"Arguments="--service""#));
    }

    #[test]
    fn services_restart_after_one_five_and_thirty_seconds() {
        let wxs = source(SOURCES[0]);
        for service in [SERVICE_NAME, WATCHDOG_SERVICE_NAME] {
            assert!(
                wxs.contains(&format!(
                    "sc.exe&quot; failure {service} {RECOVERY_ACTIONS}\""
                )),
                "{service}: recovery actions"
            );
            assert!(
                wxs.contains(&format!("sc.exe&quot; failureflag {service} 1\"")),
                "{service}: recovery on non-crash failures"
            );
            assert!(wxs.contains(&format!(r#"<ServiceInstall Name="{service}""#)));
            assert!(wxs.contains(&format!(r#"<ServiceControl Name="{service}""#)));
        }
        // Neither service uses a delayed start (#56).
        assert!(!wxs.contains(r#"DelayedAutoStart="yes""#));
        assert_eq!(wxs.matches(r#"DelayedAutoStart="no""#).count(), 2);
        // No other restart timing is left anywhere in the sources.
        assert_eq!(wxs.matches("actions= ").count(), 2);
        // Restricted RequiredPrivileges and operational event-log manifest (#56).
        assert!(wxs.contains(r#"Id="ConfigurePrivileges""#));
        assert!(wxs.contains("sc.exe&quot; privs PalisadeAgent SeSecurityPrivilege/"));
        assert!(wxs.contains(r#"Id="ConfigureWatchdogPrivileges""#));
        assert!(wxs.contains("sc.exe&quot; privs PalisadeWatchdog SeChangeNotifyPrivilege"));
        assert!(wxs.contains(r#"Id="RegisterEventLogManifest""#));
        assert!(wxs.contains(r#"Id="UnregisterEventLogManifest""#));
        assert!(wxs.contains(r#"$(var.BinDir)\palisade-session.exe"#));
    }

    #[test]
    fn the_watchdog_is_registered_only_when_it_is_shipped() {
        let wxs = source(SOURCES[0]);
        let guarded: String = wxs
            .split(r#"<?if $(var.Watchdog) = "yes" ?>"#)
            .skip(1)
            .filter_map(|rest| rest.split("<?endif?>").next())
            .collect();
        assert!(!guarded.is_empty());
        // Everything about the watchdog is inside the guard.
        assert_eq!(
            wxs.matches(WATCHDOG_SERVICE_NAME).count(),
            guarded.matches(WATCHDOG_SERVICE_NAME).count()
        );
        assert!(guarded.contains(&format!(r"$(var.BinDir)\{WATCHDOG_BIN}.exe")));
        let with = [super::super::Binary {
            package: WATCHDOG_BIN,
            bin: WATCHDOG_BIN,
            description: "watchdog",
        }];
        assert!(ships_watchdog(&with));
        assert!(!ships_watchdog(&[]));
        let shipped = ships_watchdog(super::super::WINDOWS_BINARIES);
        let v = Version::parse("0.1.0").unwrap();
        let inputs = Inputs {
            target: Target::WindowsX64,
            version: &v,
            bin_dir: Path::new("b"),
            out_dir: Path::new("o"),
            target_dir: Path::new("t"),
        };
        let d = defines(Path::new("r"), &inputs).unwrap();
        let want = if shipped { "yes" } else { "no" };
        assert!(d.contains(&("Watchdog".to_owned(), want.to_owned())));
    }

    #[test]
    fn package_names_and_codes() {
        let v = Version::parse("0.2.0-rc.1").unwrap();
        assert_eq!(
            file_name(Target::WindowsX64, &v),
            "Palisade-0.2.0-rc.1-x64.msi"
        );
        assert_eq!(
            file_name(Target::WindowsArm64, &v),
            "Palisade-0.2.0-rc.1-arm64.msi"
        );
        assert_ne!(
            upgrade_code(Target::WindowsX64),
            upgrade_code(Target::WindowsArm64)
        );
        let inputs = Inputs {
            target: Target::WindowsArm64,
            version: &v,
            bin_dir: Path::new("b"),
            out_dir: Path::new("o"),
            target_dir: Path::new("t"),
        };
        let d = defines(Path::new("r"), &inputs).unwrap();
        assert!(d.contains(&("MsiVersion".to_owned(), "0.2.0".to_owned())));
        assert!(d.contains(&(
            "UpgradeCode".to_owned(),
            upgrade_code(Target::WindowsArm64).to_owned()
        )));
        // Every variable the sources use is defined.
        let used: String = SOURCES.iter().map(|s| source(s)).collect();
        let names: Vec<&str> = d.iter().map(|(n, _)| n.as_str()).collect();
        for part in used.split("$(var.").skip(1) {
            let name = part.split(')').next().unwrap();
            assert!(names.contains(&name), "undefined WiX variable {name}");
        }
    }

    #[test]
    fn the_licence_dialog_carries_the_disclaimer_and_both_licences() {
        let rtf = source(LICENSE_RTF);
        let plain = rtf.replace('\n', " ");
        assert!(plain.contains(
            "Palisade is an educational, personal-development project. It is not a replacement for \
             commercial application control products and comes with no support or warranty. Do not \
             rely on it to protect production systems."
        ));
        assert!(plain.contains("Apache License, Version 2.0"));
        assert!(plain.contains("MIT"));
    }

    /// Server Core has no desktop shell, so nothing starts the notifier
    /// there (#68), whatever `NO_TRAY` says.
    #[test]
    fn server_core_omits_the_notifier_and_its_autostart() {
        let wxs = source(SOURCES[0]);
        assert!(wxs.contains(
            r#"<Component Id="Tray" Directory="INSTALLFOLDER" Transitive="yes" Condition="NOT (INSTALLATION_TYPE = &quot;Server Core&quot;)">"#
        ));
        assert!(wxs.contains(
            r#"<Component Id="TrayAutostart" Directory="INSTALLFOLDER" Transitive="yes" Condition="NOT (NO_TRAY = &quot;1&quot;) AND NOT (INSTALLATION_TYPE = &quot;Server Core&quot;)">"#
        ));
        assert!(wxs.contains(
            r#"<RegistrySearch Root="HKLM" Key="$(var.OsVersionKey)" Name="InstallationType" Type="raw" Bitness="always64" />"#
        ));
    }

    #[test]
    fn os_identifiers_stay_in_one_file() {
        for path in SOURCES.iter().chain([&LICENSE_RTF, &SMOKE_TEST]) {
            let text = source(path).to_ascii_lowercase();
            assert!(
                !text.contains("currentversion"),
                "{path}: use $(var.RunKey)"
            );
        }
    }
}
