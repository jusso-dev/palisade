//! `cargo xtask release` and `cargo xtask sign`: the release pipeline's
//! steps (#24). `.github/workflows/release.yml` runs them; see
//! `docs/releasing.md`.
//!
//! ```text
//! cargo xtask release prepare <version>    bump the workspace version and add the CHANGELOG.md section
//! cargo xtask release check-tag <tag>      the tag is vX.Y.Z[-pre], annotated, signed, and matches Cargo.toml
//! cargo xtask release notes <version>      print the CHANGELOG.md section (the release notes)
//! cargo xtask release checksums <dir>      write <dir>/SHA256SUMS
//! cargo xtask release verify-checksums <dir>
//! cargo xtask release provenance <dir>     every artefact set has its SBOM, listed in SHA256SUMS (#226)
//! cargo xtask release verify-sboms <dir>   the SBOMs in <dir> are the ones this checkout generates (#226)
//! cargo xtask release compare-builds <a> <b> [--advisory]
//!                                          two builds of one commit are byte for byte the same (#226)
//! cargo xtask release verify <dir> [--allow-untimestamped]
//!                                          every PE and package in <dir>, and every PE inside
//!                                          each package, has a valid timestamped signature
//! cargo xtask sign --signer <kind> [--verify] [--no-timestamp] <file>...
//! ```

pub mod changelog;
pub mod checksums;
pub mod reproducible;
pub mod sign;

use std::path::Path;
use std::process::Command;

use crate::dist::version::Version;

/// A release tag: `v` and a SemVer version without build metadata, whose
/// pre-release part, if any, is `alpha.N`, `beta.N` or `rc.N`.
pub fn parse_tag(tag: &str) -> Result<Version, String> {
    let text = tag.strip_prefix('v').ok_or_else(|| {
        format!("tag `{tag}`: release tags are v<MAJOR>.<MINOR>.<PATCH>[-alpha.N|-beta.N|-rc.N]")
    })?;
    let version = Version::parse(text)?;
    if version.build.is_some() {
        return Err(format!("tag `{tag}`: no build metadata in release tags"));
    }
    if let Some(pre) = &version.pre {
        let ok = pre.split_once('.').is_some_and(|(kind, n)| {
            ["alpha", "beta", "rc"].contains(&kind)
                && !n.is_empty()
                && n.bytes().all(|b| b.is_ascii_digit())
                && (n == "0" || !n.starts_with('0'))
        });
        if !ok {
            return Err(format!(
                "tag `{tag}`: the pre-release part must be alpha.N, beta.N or rc.N"
            ));
        }
    }
    Ok(version)
}

/// Whether a version is a pre-release (published with the pre-release flag).
pub const fn is_prerelease(version: &Version) -> bool {
    version.pre.is_some()
}

/// The `workspace.package.version` in a root `Cargo.toml`.
pub fn workspace_version(manifest: &str) -> Result<String, String> {
    let table: toml::Table = manifest.parse().map_err(|e| format!("Cargo.toml: {e}"))?;
    table
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("version"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "Cargo.toml: no workspace.package.version".to_owned())
}

/// Replaces the `version = "..."` line of `[workspace.package]`, leaving
/// every other byte as it was.
pub fn set_workspace_version(manifest: &str, version: &str) -> Result<String, String> {
    let mut out = String::with_capacity(manifest.len());
    let mut in_package = false;
    let mut done = false;
    for line in manifest.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_package = trimmed == "[workspace.package]";
        }
        if in_package && !done && trimmed.starts_with("version") && trimmed.contains('=') {
            // Keep the line's own ending (CRLF on a Windows checkout).
            let ending = if line.ends_with("\r\n") {
                "\r\n"
            } else if line.ends_with('\n') {
                "\n"
            } else {
                ""
            };
            out.push_str(&format!("version = \"{version}\"{ending}"));
            done = true;
        } else {
            out.push_str(line);
        }
    }
    if !done {
        return Err("Cargo.toml: no version line in [workspace.package]".to_owned());
    }
    if workspace_version(&out)? != version {
        return Err("Cargo.toml: the version line could not be replaced".to_owned());
    }
    Ok(out)
}

/// What `git cat-file -p <tag>` shows about a tag object.
#[derive(Debug, PartialEq, Eq)]
pub struct TagObject {
    pub object: String,
    pub signed: bool,
}

/// Parses `git cat-file -t` and `-p` output for a tag. A lightweight tag
/// (type `commit`) is refused.
pub fn parse_tag_object(kind: &str, body: &str) -> Result<TagObject, String> {
    if kind.trim() != "tag" {
        return Err(
            "the tag is lightweight; release tags must be annotated (git tag -s)".to_owned(),
        );
    }
    let object = body
        .lines()
        .find_map(|l| l.strip_prefix("object "))
        .ok_or("the tag object has no `object` line")?
        .to_owned();
    Ok(TagObject {
        object,
        signed: ends_with_signature(body),
    })
}

/// Git appends a tag's signature after its message, so a signed tag object
/// ends with one complete armoured block. A marker anywhere else, such as
/// inside the message, does not count.
fn ends_with_signature(body: &str) -> bool {
    let lines: Vec<&str> = body.trim_end().lines().map(str::trim_end).collect();
    ["PGP", "SSH"].iter().any(|kind| {
        let begin = format!("-----BEGIN {kind} SIGNATURE-----");
        let end = format!("-----END {kind} SIGNATURE-----");
        lines.last() == Some(&end.as_str())
            && lines
                .iter()
                .rposition(|l| *l == begin)
                .is_some_and(|at| at + 1 < lines.len() - 1)
    })
}

/// `release check-tag <tag>`: the tag's name, that it is annotated and
/// signed, and that `Cargo.toml` at the tagged commit has its version. The
/// signature's key is checked by GitHub's tag protection and by the
/// maintainer; a runner has no trusted keyring to check it against.
pub fn check_tag(root: &Path, tag: &str) -> Result<Version, String> {
    let version = parse_tag(tag)?;
    let git = |args: &[&str]| -> Result<String, String> {
        let out = Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .map_err(|e| format!("cannot run git: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        String::from_utf8(out.stdout).map_err(|_| "git output is not UTF-8".to_owned())
    };
    let reference = format!("refs/tags/{tag}");
    let kind = git(&["cat-file", "-t", &reference])?;
    let object = parse_tag_object(&kind, &git(&["cat-file", "-p", &reference])?)?;
    if !object.signed {
        return Err(format!(
            "tag {tag} is not signed; sign release tags (git tag -s, with GPG or SSH)"
        ));
    }
    let manifest = git(&["show", &format!("{}:Cargo.toml", object.object)])?;
    let declared = workspace_version(&manifest)?;
    if declared != version.to_string() {
        return Err(format!(
            "tag {tag} is version {version}, but Cargo.toml at that commit says {declared}"
        ));
    }
    Ok(version)
}

/// `release prepare <version>`: the new version in `Cargo.toml` and
/// `Cargo.lock`, and a new `CHANGELOG.md` section from the commit subjects since the last release
/// tag. Returns the changelog section.
pub fn prepare(root: &Path, version: &str, date: &str) -> Result<String, String> {
    let parsed = parse_tag(&format!("v{version}"))?;
    let manifest_path = root.join("Cargo.toml");
    let manifest = read(&manifest_path)?;
    let current = Version::parse(&workspace_version(&manifest)?)?;
    if !newer(&parsed, &current) && parsed != current {
        return Err(format!(
            "{version} is not newer than the current version {current}"
        ));
    }
    let previous = Command::new("git")
        .args([
            "describe",
            "--tags",
            "--abbrev=0",
            "--match",
            "v[0-9]*",
            "HEAD",
        ])
        .current_dir(root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_owned());
    let range = previous.map_or_else(|| "HEAD".to_owned(), |tag| format!("{tag}..HEAD"));
    let out = Command::new("git")
        .args(["log", "--first-parent", "--reverse", "--format=%s", &range])
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run git log: {e}"))?;
    if !out.status.success() {
        return Err(format!("git log {range} failed"));
    }
    let subjects: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    let section = changelog::render_release(version, date, &subjects);
    let changelog_path = root.join("CHANGELOG.md");
    let existing = match std::fs::read_to_string(&changelog_path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("cannot read CHANGELOG.md: {e}")),
    };
    // A rerun after a failed lock refresh finds its own section and keeps
    // it, then finishes the remaining steps.
    let updated = if parsed == current && changelog::excerpt(&existing, version).is_ok() {
        existing
    } else {
        changelog::insert(&existing, &section, version)?
    };
    write(&changelog_path, &updated)?;
    write(&manifest_path, &set_workspace_version(&manifest, version)?)?;
    // The release builds with --locked, so the lock file must record the
    // new version of every workspace crate. `--workspace` touches only them.
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        .args(["update", "--workspace", "--offline"])
        .current_dir(root)
        .status()
        .map_err(|e| format!("cannot run cargo update: {e}"))?;
    if !status.success() {
        return Err(
            "cargo update --workspace failed; Cargo.lock still has the old version (rerun after fixing it)".to_owned(),
        );
    }
    // Each fuzz workspace has its own lock file, which records the
    // workspace crates' version too; re-lock it as check-fuzz-locks asks.
    for project in crate::fuzz::PROJECTS {
        let manifest = root.join(project.dir).join("Cargo.toml");
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let status = Command::new(cargo)
            .args([
                "metadata",
                "--format-version",
                "1",
                "--offline",
                "--manifest-path",
            ])
            .arg(&manifest)
            .stdout(std::process::Stdio::null())
            .current_dir(root)
            .status()
            .map_err(|e| format!("cannot run cargo metadata: {e}"))?;
        if !status.success() {
            return Err(format!(
                "cannot re-lock {} (rerun after fixing it)",
                manifest.display()
            ));
        }
    }
    Ok(section)
}

/// SemVer precedence for the versions release tags allow.
pub fn newer(a: &Version, b: &Version) -> bool {
    let core = |v: &Version| (v.major, v.minor, v.patch);
    if core(a) != core(b) {
        return core(a) > core(b);
    }
    match (&a.pre, &b.pre) {
        (None, Some(_)) => true,
        (Some(_), None) | (None, None) => false,
        (Some(x), Some(y)) => {
            let rank = |p: &str| -> (u8, u64) {
                let (kind, n) = p.split_once('.').unwrap_or((p, "0"));
                let k = match kind {
                    "alpha" => 0,
                    "beta" => 1,
                    _ => 2,
                };
                (k, n.parse().unwrap_or(0))
            };
            rank(x) > rank(y)
        }
    }
}

/// `release provenance <dir>`: the release files in `dir` carry what the
/// provenance job attests (#226): the CycloneDX SBOM of every artefact set
/// for `version`, each well formed and listed in `SHA256SUMS`, so the
/// release key's signature covers it. Returns how many SBOMs it checked.
pub fn provenance(dir: &Path, version: &str) -> Result<usize, String> {
    let sums = read(&dir.join("SHA256SUMS"))?;
    let listed: Vec<&str> = sums
        .lines()
        .filter_map(|l| l.split_once("  ").map(|(_, name)| name))
        .collect();
    let sets = crate::sbom::sets(version, &crate::dist::Target::ALL);
    let mut problems = Vec::new();
    for set in &sets {
        let path = dir.join(&set.file);
        let checked = read(&path).and_then(|text| {
            let doc: serde_json::Value =
                serde_json::from_str(&text).map_err(|e| format!("{}: {e}", set.file))?;
            if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.5" {
                return Err(format!("{}: not a CycloneDX 1.5 SBOM", set.file));
            }
            if doc["metadata"]["component"]["version"] != version {
                return Err(format!("{}: not the SBOM of version {version}", set.file));
            }
            crate::sbom::check(&doc).map_err(|e| format!("{}: {e}", set.file))
        });
        if let Err(error) = checked {
            problems.push(error);
        }
        if !listed.contains(&set.file.as_str()) {
            problems.push(format!("{}: not listed in SHA256SUMS", set.file));
        }
    }
    if problems.is_empty() {
        Ok(sets.len())
    } else {
        Err(problems.join("\n"))
    }
}

/// `release verify-sboms <dir>`: regenerates every SBOM from this checkout
/// (which must be the release's commit) and checks that each one in `dir`
/// is byte for byte the same (#226). The SBOMs are deterministic, so a
/// published SBOM that differs was not generated from this source and
/// `Cargo.lock`. Returns how many SBOMs matched.
pub fn verify_sboms(root: &Path, dir: &Path) -> Result<usize, String> {
    let work = tempfile::tempdir().map_err(|e| format!("cannot create a work directory: {e}"))?;
    let generated = crate::sbom::run(root, &[], Some(work.path()))?;
    let names: Vec<String> = generated
        .iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect();
    compare_sboms(work.path(), dir, &names)
}

/// Compares each of `names` in `generated` with the same file in `published`.
pub fn compare_sboms(
    generated: &Path,
    published: &Path,
    names: &[String],
) -> Result<usize, String> {
    if names.is_empty() {
        return Err("no SBOMs to compare".to_owned());
    }
    let mut problems = Vec::new();
    for name in names {
        let want = std::fs::read(generated.join(name))
            .map_err(|e| format!("cannot read the regenerated {name}: {e}"))?;
        match std::fs::read(published.join(name)) {
            Ok(got) if got == want => {}
            Ok(_) => problems.push(format!(
                "{name}: differs from the SBOM this checkout generates; it was not built from this source and Cargo.lock"
            )),
            Err(e) => problems.push(format!("{name}: {e}")),
        }
    }
    if problems.is_empty() {
        Ok(names.len())
    } else {
        Err(problems.join("\n"))
    }
}

/// The files `release verify` checks: every signable file in `dir`, and
/// every PE inside each package, extracted with an administrative install
/// (`msiexec /a`, which only unpacks) into `work`.
pub fn verify_dir(
    root: &Path,
    dir: &Path,
    work: &Path,
    timestamp: sign::Timestamp,
) -> Result<usize, String> {
    let mut runner = sign::ProcessRunner {
        secrets: Vec::new(),
    };
    let mut files = list_signable(dir)?;
    if files.is_empty() {
        return Err(format!("{}: nothing to verify", dir.display()));
    }
    let packages: Vec<std::path::PathBuf> = files
        .iter()
        .filter(|f| f.extension().is_some_and(|e| e.eq_ignore_ascii_case("msi")))
        .cloned()
        .collect();
    // A directory of this run's own, so two runs cannot swap packages.
    let work = work.join(format!("run-{}", std::process::id()));
    let _cleanup = RemoveOnDrop(work.clone());
    for (index, package) in packages.iter().enumerate() {
        // The package's own signature first: an administrative install runs
        // the package's actions, so only a validly signed one is opened.
        sign::verify_file(root, timestamp, &mut runner, package)
            .map_err(|e| format!("{}: {e}; not unpacking it", package.display()))?;
        // Windows Installer needs absolute paths with backslashes.
        let package =
            std::path::absolute(package).map_err(|e| format!("{}: {e}", package.display()))?;
        let target = std::path::absolute(work.join(format!("msi-{index}")))
            .map_err(|e| format!("{}: {e}", work.display()))?;
        if target.exists() {
            std::fs::remove_dir_all(&target)
                .map_err(|e| format!("cannot clear {}: {e}", target.display()))?;
        }
        std::fs::create_dir_all(&target)
            .map_err(|e| format!("cannot create {}: {e}", target.display()))?;
        let status = Command::new("msiexec")
            .arg("/a")
            .arg(&package)
            .arg("/qn")
            .arg(format!("TARGETDIR={}", target.display()))
            .status()
            .map_err(|e| format!("cannot run msiexec: {e}"))?;
        if !status.success() {
            return Err(format!("{}: cannot unpack ({status})", package.display()));
        }
        let inner = list_signable_recursive(&target)?;
        let pes = inner
            .iter()
            .filter(|f| !f.extension().is_some_and(|e| e.eq_ignore_ascii_case("msi")))
            .count();
        if pes == 0 {
            return Err(format!("{}: no executables inside", package.display()));
        }
        files.extend(
            inner
                .into_iter()
                .filter(|f| !f.extension().is_some_and(|e| e.eq_ignore_ascii_case("msi"))),
        );
    }
    let mut failures = Vec::new();
    for file in &files {
        if let Err(error) = sign::verify_file(root, timestamp, &mut runner, file) {
            println!(
                "::error title=Unsigned or invalid::{}: {error}",
                file.display()
            );
            failures.push(file.display().to_string());
        }
    }
    if failures.is_empty() {
        Ok(files.len())
    } else {
        Err(format!(
            "{} of {} files failed verification: {}",
            failures.len(),
            files.len(),
            failures.join(", ")
        ))
    }
}

/// Removes a directory when dropped, whatever happened.
struct RemoveOnDrop(std::path::PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `true` for a real calendar date written `YYYY-MM-DD`.
pub fn is_calendar_date(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num = |r: std::ops::Range<usize>| {
        text.get(r)
            .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse::<u32>().ok())
    };
    let (Some(y), Some(m), Some(d)) = (num(0..4), num(5..7), num(8..10)) else {
        return false;
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    y >= 2000 && (1..=days).contains(&d)
}

fn list_signable(dir: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let mut out = Vec::new();
    for entry in
        std::fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?
    {
        let path = entry
            .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
            .path();
        if path.is_file() && sign::is_signable(&path) {
            out.push(path);
        }
    }
    out.sort();
    Ok(out)
}

fn list_signable_recursive(dir: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in std::fs::read_dir(&current)
            .map_err(|e| format!("cannot read {}: {e}", current.display()))?
        {
            let path = entry
                .map_err(|e| format!("cannot read {}: {e}", current.display()))?
                .path();
            if path.is_dir() {
                stack.push(path);
            } else if sign::is_signable(&path) {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_tags() {
        assert_eq!(parse_tag("v0.1.0").unwrap().to_string(), "0.1.0");
        for ok in ["v0.1.0-alpha.1", "v1.2.3-beta.0", "v1.0.0-rc.10"] {
            assert!(parse_tag(ok).is_ok(), "{ok}");
            assert!(is_prerelease(&parse_tag(ok).unwrap()));
        }
        assert!(!is_prerelease(&parse_tag("v1.0.0").unwrap()));
        for bad in [
            "0.1.0",
            "v0.1",
            "v0.1.0+build",
            "v0.1.0-dev.1",
            "v0.1.0-rc",
            "v0.1.0-rc.01",
            "v0.1.0-rc.1.2",
            "vx",
        ] {
            assert!(parse_tag(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn version_precedence() {
        let v = |s: &str| Version::parse(s).unwrap();
        assert!(newer(&v("0.2.0"), &v("0.1.9")));
        assert!(newer(&v("0.2.0"), &v("0.2.0-rc.1")));
        assert!(newer(&v("0.2.0-rc.2"), &v("0.2.0-rc.1")));
        assert!(newer(&v("0.2.0-rc.1"), &v("0.2.0-beta.9")));
        assert!(newer(&v("0.2.0-beta.1"), &v("0.2.0-alpha.3")));
        assert!(newer(&v("0.2.0-rc.10"), &v("0.2.0-rc.9")));
        assert!(!newer(&v("0.1.0"), &v("0.1.0")));
        assert!(!newer(&v("0.2.0-rc.1"), &v("0.2.0")));
    }

    #[test]
    fn bumps_only_the_workspace_version() {
        let manifest = "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace.dependencies]\nx = { version = \"1.0\" }\n";
        let bumped = set_workspace_version(manifest, "0.2.0-rc.1").unwrap();
        assert_eq!(
            bumped,
            manifest.replace("version = \"0.1.0\"", "version = \"0.2.0-rc.1\"")
        );
        assert_eq!(workspace_version(&bumped).unwrap(), "0.2.0-rc.1");
        assert!(set_workspace_version("[workspace]\n", "1.0.0").is_err());
        let root =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../Cargo.toml"))
                .unwrap();
        let current = workspace_version(&root).unwrap();
        assert_eq!(set_workspace_version(&root, &current).unwrap(), root);
        let crlf = manifest.replace('\n', "\r\n");
        assert_eq!(
            set_workspace_version(&crlf, "0.2.0").unwrap(),
            crlf.replace("\"0.1.0\"", "\"0.2.0\"")
        );
    }

    #[test]
    fn tag_objects() {
        let body = "object 1111111111111111111111111111111111111111\ntype commit\ntag v0.1.0\ntagger A <a@example.invalid> 1 +0000\n\nRelease 0.1.0\n";
        let unsigned = parse_tag_object("tag\n", body).unwrap();
        assert_eq!(unsigned.object, "1111111111111111111111111111111111111111");
        assert!(!unsigned.signed);
        // A marker in the message is not a signature.
        let forged = format!("{body}-----BEGIN SSH SIGNATURE-----\nquoted\n");
        assert!(!parse_tag_object("tag", &forged).unwrap().signed);
        let quoted = body.replace(
            "Release 0.1.0",
            "-----BEGIN PGP SIGNATURE-----\nx\n-----END PGP SIGNATURE-----\nmore text",
        );
        assert!(!parse_tag_object("tag", &quoted).unwrap().signed);
        for kind in ["SSH", "PGP"] {
            let signed = format!(
                "{body}-----BEGIN {kind} SIGNATURE-----\nabc\n-----END {kind} SIGNATURE-----\n"
            );
            assert!(parse_tag_object("tag", &signed).unwrap().signed, "{kind}");
        }
        assert!(
            parse_tag_object("commit", body)
                .unwrap_err()
                .contains("lightweight")
        );
        assert!(parse_tag_object("tag", "type commit\n").is_err());
    }

    #[test]
    fn calendar_dates() {
        for ok in ["2026-12-01", "2028-02-29", "2000-02-29", "2026-12-31"] {
            assert!(is_calendar_date(ok), "{ok}");
        }
        for bad in [
            "",
            "2026-02-30",
            "2027-02-29",
            "1900-02-29",
            "2026-13-01",
            "2026-00-10",
            "2026-1-01",
            "2026/12/01",
            "20261201xx",
            "+026-12-01",
        ] {
            assert!(!is_calendar_date(bad), "{bad}");
        }
    }

    #[test]
    fn provenance_needs_every_sbom_listed() {
        let dir = std::env::temp_dir().join(format!("xtask-provenance-{}", std::process::id()));
        let _cleanup = RemoveOnDrop(dir.clone());
        std::fs::create_dir_all(&dir).unwrap();
        let sets = crate::sbom::sets("0.2.0", &crate::dist::Target::ALL);
        let mut sums = String::new();
        for set in &sets {
            let doc = serde_json::json!({
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": { "component": { "bom-ref": "p", "version": "0.2.0" } },
                "components": [],
                "dependencies": [{ "ref": "p", "dependsOn": [] }],
            });
            std::fs::write(dir.join(&set.file), doc.to_string()).unwrap();
            sums.push_str(&format!("{}  {}\n", "0".repeat(64), set.file));
        }
        std::fs::write(dir.join("SHA256SUMS"), &sums).unwrap();
        assert_eq!(provenance(&dir, "0.2.0").unwrap(), 3);
        // Another version's SBOMs do not count.
        assert!(provenance(&dir, "0.2.1").is_err());
        // An SBOM missing from SHA256SUMS is refused.
        let first = sums.lines().next().unwrap().to_owned();
        std::fs::write(
            dir.join("SHA256SUMS"),
            sums.replace(&format!("{first}\n"), ""),
        )
        .unwrap();
        let error = provenance(&dir, "0.2.0").unwrap_err();
        assert!(error.contains("not listed"), "{error}");
        // So is a missing SBOM.
        std::fs::write(dir.join("SHA256SUMS"), &sums).unwrap();
        std::fs::remove_file(dir.join(&sets[1].file)).unwrap();
        assert!(provenance(&dir, "0.2.0").is_err());
    }

    #[test]
    fn published_sboms_must_match_the_regenerated_ones() {
        let base = tempfile::tempdir().unwrap();
        let (generated, published) = (base.path().join("g"), base.path().join("p"));
        std::fs::create_dir_all(&generated).unwrap();
        std::fs::create_dir_all(&published).unwrap();
        let names = ["a.cdx.json".to_owned(), "b.cdx.json".to_owned()];
        for name in &names {
            std::fs::write(generated.join(name), b"{\"bomFormat\":\"CycloneDX\"}\n").unwrap();
            std::fs::write(published.join(name), b"{\"bomFormat\":\"CycloneDX\"}\n").unwrap();
        }
        assert_eq!(compare_sboms(&generated, &published, &names).unwrap(), 2);

        // One tampered byte fails, naming the file.
        std::fs::write(
            published.join("b.cdx.json"),
            b"{\"bomFormat\":\"CycloneDx\"}\n",
        )
        .unwrap();
        let error = compare_sboms(&generated, &published, &names).unwrap_err();
        assert!(
            error.contains("b.cdx.json") && error.contains("differs"),
            "{error}"
        );
        assert!(!error.contains("a.cdx.json"), "{error}");

        // A missing SBOM fails too.
        std::fs::remove_file(published.join("a.cdx.json")).unwrap();
        let error = compare_sboms(&generated, &published, &names).unwrap_err();
        assert!(error.contains("a.cdx.json"), "{error}");

        assert!(compare_sboms(&generated, &published, &[]).is_err());
    }
}

/// The release workflow's safety rules, checked against
/// `.github/workflows/release.yml`.
#[cfg(test)]
mod workflow_tests {
    use yaml_rust2::{Yaml, YamlLoader};

    fn workflow() -> Yaml {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../.github/workflows/release.yml");
        let source = std::fs::read_to_string(path).unwrap();
        YamlLoader::load_from_str(&source).unwrap().remove(0)
    }

    fn jobs(w: &Yaml) -> Vec<(String, Yaml)> {
        w["jobs"]
            .as_hash()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.as_str().unwrap().to_owned(), v.clone()))
            .collect()
    }

    fn text(job: &Yaml) -> String {
        let mut out = String::new();
        let mut emitter = yaml_rust2::YamlEmitter::new(&mut out);
        emitter.dump(job).unwrap();
        out
    }

    /// Secrets only in the job that runs in the approval-gated environment.
    #[test]
    fn secrets_are_only_in_the_signing_environment() {
        let w = workflow();
        for (name, job) in jobs(&w) {
            let body = text(&job);
            if body.contains("secrets.") {
                assert_eq!(name, "sign", "{name} reads a secret");
                assert_eq!(job["environment"].as_str(), Some("release-signing"));
            }
        }
        let sign = &w["jobs"]["sign"];
        assert_eq!(sign["environment"].as_str(), Some("release-signing"));
        assert!(!text(sign).contains("set -x"));
    }

    /// Pull requests run only the dry run, which can neither sign for real
    /// nor publish.
    #[test]
    fn pull_requests_run_only_the_dry_run() {
        let w = workflow();
        for (name, job) in jobs(&w) {
            let condition = job["if"].as_str().unwrap_or("");
            let on_pr = name == "dry-run";
            assert_eq!(
                condition.contains("'pull_request'"),
                on_pr,
                "{name}: if = {condition}"
            );
            if !on_pr && job["needs"].is_badvalue() {
                assert_eq!(
                    condition, "github.event_name == 'push'",
                    "{name} must only run for tags"
                );
            }
        }
        let dry = text(&w["jobs"]["dry-run"]);
        assert!(dry.contains("--sign test-ca"));
        assert!(!dry.contains("gh release") && !dry.contains("environment"));
        assert!(
            w["jobs"]["dry-run"]["permissions"].is_badvalue(),
            "the dry run stays read-only"
        );
        assert_eq!(w["on"]["push"]["tags"][0].as_str(), Some("v*"));
    }

    /// Release signing never skips timestamps, and the draft is published
    /// only after verification.
    #[test]
    fn releases_are_timestamped_and_verified_before_publishing() {
        let w = workflow();
        let all = text(&w);
        assert!(!all.contains("--no-timestamp"));
        let verify = text(&w["jobs"]["verify"]);
        assert!(verify.contains("cargo xtask release verify target/verify-arch"));
        let runners: Vec<&str> = w["jobs"]["verify"]["strategy"]["matrix"]["include"]
            .as_vec()
            .unwrap()
            .iter()
            .map(|e| e["os"].as_str().unwrap())
            .collect();
        assert_eq!(
            runners,
            ["windows-latest", "windows-11-arm"],
            "each package is verified on its own architecture"
        );
        assert!(!verify.contains("--allow-untimestamped"));
        let needs: Vec<&str> = w["jobs"]["publish"]["needs"]
            .as_vec()
            .unwrap()
            .iter()
            .map(|n| n.as_str().unwrap())
            .collect();
        assert!(needs.contains(&"verify") && needs.contains(&"provenance"));
        assert!(text(&w["jobs"]["publish"]).contains("--draft=false"));
        // Everything before publishing works on a draft.
        assert!(text(&w["jobs"]["check-tag"]).contains("--draft"));
    }

    /// Only `provenance` can mint an OIDC token or write attestations, it
    /// attests only after `verify`, and it never sees a secret or writes to
    /// the release. Every artefact set's SBOM is attested.
    #[test]
    fn only_the_provenance_job_attests() {
        let w = workflow();
        for (name, job) in jobs(&w) {
            let permissions = text(&job["permissions"]);
            let attests = permissions.contains("id-token") || permissions.contains("attestations");
            assert_eq!(attests, name == "provenance", "{name}: {permissions}");
        }
        let job = &w["jobs"]["provenance"];
        assert_eq!(job["permissions"]["id-token"].as_str(), Some("write"));
        assert_eq!(job["permissions"]["attestations"].as_str(), Some("write"));
        assert_eq!(job["permissions"]["contents"].as_str(), Some("read"));
        let needs: Vec<&str> = job["needs"]
            .as_vec()
            .unwrap()
            .iter()
            .map(|n| n.as_str().unwrap())
            .collect();
        assert!(needs.contains(&"verify"));
        let body = text(job);
        assert!(!body.contains("secrets."));
        assert!(body.contains("ssh-keygen -Y verify"));
        assert!(body.contains("cargo xtask release provenance target/provenance"));
        assert!(body.contains("subject-checksums: target/provenance/SHA256SUMS"));
        for set in ["x64.cdx.json", "arm64.cdx.json", "linux-x64.cdx.json"] {
            assert!(body.contains(set), "{set} is not attested");
        }
        // The SBOMs are written without secrets and signed via SHA256SUMS.
        assert!(text(&w["jobs"]["server"]).contains("cargo xtask sbom"));
        assert!(text(&w["jobs"]["sign"]).contains("'*.cdx.json'"));
        assert!(text(&w["jobs"]["dry-run"]).contains("cargo xtask release provenance"));
    }

    /// The update manifests are signed in the secret-holding job, before
    /// SHA256SUMS is written, with the key only from the environment, and
    /// checked again by `verify`.
    #[test]
    fn the_update_manifests_are_signed_and_verified() {
        let w = workflow();
        let sign = text(&w["jobs"]["sign"]);
        let at = |needle: &str| sign.find(needle).unwrap_or_else(|| panic!("{needle}"));
        assert!(at("update sign target/final") < at("release checksums target/final"));
        assert!(sign.contains("secrets.PALISADE_UPDATE_SIGNING_KEY"));
        assert!(sign.contains("update-signing.pem"));
        assert!(sign.contains("palisade-*-update.json"));
        assert_eq!(
            w["jobs"]["sign"]["environment"].as_str(),
            Some("release-signing")
        );
        let verify = text(&w["jobs"]["verify"]);
        assert!(verify.contains("update verify") && verify.contains("--require-all"));
        assert!(!verify.contains("secrets."));
    }

    /// The tag check refuses to go on without signing configured, and
    /// verifies the tag signature against committed keys.
    #[test]
    fn a_tag_without_signing_configured_fails() {
        let check = text(&workflow()["jobs"]["check-tag"]);
        assert!(check.contains("tag -v") && check.contains("allowed_tag_signers"));
        assert!(check.contains("^{commit}") && check.contains("GITHUB_SHA"));
        let verify = text(&workflow()["jobs"]["verify"]);
        assert!(verify.contains("ssh-keygen -Y verify") && verify.contains("release-checksum.pub"));
        assert!(check.contains("vars.RELEASE_SIGNER") && check.contains("pfx|cloud-hsm)"));
        assert!(check.contains("Signing not configured"));
    }
}
