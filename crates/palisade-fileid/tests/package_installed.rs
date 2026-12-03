//! Installed packages against a package the OS really installed (#333).
//! Windows with `os-trust` only; runs when `PALISADE_INSTALL_TEST_PACKAGE` is set.
#![cfg(all(windows, feature = "os-trust"))]
#![allow(clippy::unwrap_used)]

#[path = "common/appx.rs"]
mod appx;
mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use palisade_fileid::package::installed::{
    AliasError, InstalledSignatureKind, OwnerLookup, resolve_alias,
};
use palisade_fileid::win::{links, package_manager, packages};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/package");
const NAME: &str = "Palisade.InstalledProbe";
const ALIAS: &str = "palisade-installed-probe.exe";

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
struct Installed;
impl Drop for Installed {
    fn drop(&mut self) {
        let _ = script(&["-Action", "remove", "-Name", NAME]);
    }
}

fn script(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new("powershell.exe")
        .env_remove("PSModulePath") // Let Windows PowerShell load its own modules.
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(format!("{FIXTURES}/os-install-package.ps1"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn manifest() -> String {
    use palisade_fileid::package::manifest::ns::{DESKTOP, UAP3};
    appx::sdk_manifest(NAME, "__PUBLISHER__", "1.0.0.0", "neutral")
        .replace("xmlns:rescap=", &format!("xmlns:uap3=\"{UAP3}\" xmlns:desktop=\"{DESKTOP}\" xmlns:rescap="))
        .replace("IgnorableNamespaces=\"uap rescap\"", "IgnorableNamespaces=\"uap uap3 desktop rescap\"")
        .replace("</Application>", &format!(
            "<Extensions><uap3:Extension Category=\"windows.appExecutionAlias\" Executable=\"tool.exe\" EntryPoint=\"Windows.FullTrustApplication\"><uap3:AppExecutionAlias><desktop:ExecutionAlias Alias=\"{ALIAS}\"/></uap3:AppExecutionAlias></uap3:Extension></Extensions></Application>"
        ))
}

fn field<'a>(text: &'a str, key: &str) -> &'a str {
    text.lines()
        .find_map(|l| {
            l.trim_start_matches('\u{feff}')
                .strip_prefix(&format!("{key}\t"))
        })
        .unwrap_or_else(|| panic!("no {key} in {text}"))
        .trim()
}

/// Final path opened with `FILE_READ_ATTRIBUTES` + `FILE_FLAG_BACKUP_SEMANTICS` (works in `WindowsApps`).
fn final_path(path: &Path) -> palisade_fileid::fsctx::NormalizedPath {
    use std::os::windows::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .access_mode(0x0080)
        .share_mode(0x7)
        .custom_flags(0x0200_0000)
        .open(path)
        .unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    links::final_path_of(&file).unwrap()
}

#[test]
fn a_signed_test_package_is_listed_mapped_and_aliased() {
    if std::env::var_os("PALISADE_INSTALL_TEST_PACKAGE").is_none() {
        eprintln!("skipped: set PALISADE_INSTALL_TEST_PACKAGE to install a test package");
        return;
    }
    let dir = Scratch(
        std::env::temp_dir().join(format!("palisade-installed-package-{}", std::process::id())),
    );
    let _ = std::fs::remove_dir_all(&dir.0);
    let (layout, out) = (dir.0.join("layout"), dir.0.join("out"));
    for d in [&layout, &out] {
        std::fs::create_dir_all(d).unwrap();
    }
    for (f, bytes) in [
        ("AppxManifest.xml", manifest().into_bytes()),
        ("logo.png", appx::PNG.to_vec()),
        ("tool.exe", common::PeBuilder::default().build()),
    ] {
        std::fs::write(layout.join(f), bytes).unwrap();
    }

    let _cleanup = Installed;
    let (code, text) = script(&[
        "-Action",
        "install",
        "-Name",
        NAME,
        "-Layout",
        layout.to_str().unwrap(),
        "-Out",
        out.to_str().unwrap(),
        "-Alias",
        ALIAS,
    ]);
    assert_eq!(code, Some(0), "{text}");
    let report = std::fs::read_to_string(out.join("installed.txt")).unwrap();
    let full_name = field(&report, "FULLNAME").to_owned();
    let (location, alias_path) = (
        PathBuf::from(field(&report, "LOCATION")),
        PathBuf::from(field(&report, "ALIAS")),
    );
    let family = format!(
        "{}_{}",
        full_name.split('_').next().unwrap(),
        full_name.rsplit('_').next().unwrap()
    );
    eprintln!("installed {full_name} in {}", location.display());

    let (all, of_family, mine) = (
        package_manager::all_users_packages().unwrap(),
        package_manager::all_users_packages_of_family(&family).unwrap(),
        packages::packages_of_family(&family).unwrap(),
    );
    let loc = final_path(&location);
    for (what, list) in [
        ("all users", &all),
        ("family", &of_family),
        ("current user", &mine),
    ] {
        let p = list
            .packages
            .iter()
            .find(|p| p.full_name.eq_ignore_ascii_case(&full_name))
            .unwrap_or_else(|| panic!("{what}: {full_name} not listed"));
        assert!(
            p.is_consistent() && !p.is_framework && !p.is_bundle && !p.is_resource_package,
            "{what}: {p:?}"
        );
        assert_eq!(
            (p.name.as_str(), &p.signature_kind, p.applications.len()),
            (NAME, &InstalledSignatureKind::Developer, 1),
            "{what}: {p:?}"
        );
        assert_eq!(
            p.install_location.as_ref().map(|l| l.match_key()),
            Some(loc.match_key()),
            "{what}"
        );
    }
    let pm = of_family
        .packages
        .iter()
        .find(|p| p.full_name == full_name)
        .unwrap();
    let me = field(&report, "USER").to_owned();
    assert_eq!(pm.is_stub, Some(false));
    assert!(pm.users.contains(&me), "{me} not in {:?}", pm.users);
    assert_eq!(
        mine.packages
            .iter()
            .find(|p| p.full_name == full_name)
            .unwrap()
            .is_stub,
        None
    );

    let (exe, outside) = (
        final_path(&location.join("tool.exe")),
        final_path(&layout.join("tool.exe")),
    );
    for list in [&all, &mine] {
        match list.owner_of(&exe) {
            OwnerLookup::Owned(o) => assert_eq!(o.full_name, full_name),
            other => panic!("{other:?}"),
        }
    }
    assert!(matches!(
        all.owner_of(&outside),
        OwnerLookup::NotOwned { .. }
    ));

    let reparse = links::read_reparse(&links::open_link_itself(&alias_path).unwrap())
        .unwrap()
        .unwrap();
    let alias = reparse.app_exec_link().unwrap();
    assert!(alias.package_family_name.eq_ignore_ascii_case(&family));
    let target = packages::resolve_alias_for_current_user(alias)
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            target.package.full_name.as_str(),
            target.executable.match_key()
        ),
        (full_name.as_str(), exe.match_key())
    );
    assert_eq!(
        resolve_alias(alias, &all).unwrap().package.full_name,
        full_name
    );
    let mut forged = alias.clone();
    forged.target_path = outside.to_win32_string();
    assert_eq!(
        packages::resolve_alias_for_current_user(&forged).unwrap(),
        Err(AliasError::TargetMismatch)
    );
    assert_eq!(
        all.packages
            .iter()
            .filter(|p| p.full_name.eq_ignore_ascii_case(&full_name))
            .count(),
        1
    );
}
