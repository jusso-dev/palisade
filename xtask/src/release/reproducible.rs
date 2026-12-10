//! `cargo xtask release compare-builds <a> <b>`: compares two builds of one
//! commit file by file (#226, reproducible builds).
//!
//! Both directories are walked recursively and every regular file is
//! compared by SHA-256 under its path relative to the directory. A file
//! present on only one side is a difference. Files whose bytes are known
//! not to be reproducible yet ([`KNOWN_NONDETERMINISTIC`]) are reported with
//! the reason and never count as a difference: docs/packaging.md#reproducibility
//! lists them. `reproducible.yml` runs this weekly in advisory mode.

use std::collections::BTreeMap;
use std::path::Path;

use sha2::{Digest as _, Sha256};

/// File-name suffixes whose bytes are expected to differ between two builds
/// of one commit, and why. Matched against the file name, not the path.
pub const KNOWN_NONDETERMINISTIC: &[(&str, &str)] = &[
    (
        ".msi",
        "each package build gets a new product code and the package database records its build time",
    ),
    (".msi.sha256", "the checksum of a package, which differs"),
];

/// How one relative path compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Same bytes on both sides.
    Same,
    /// Both sides have it and the bytes differ.
    Differs,
    /// Different or missing, but listed in [`KNOWN_NONDETERMINISTIC`].
    Known(&'static str),
    /// Only in the first directory.
    OnlyInA,
    /// Only in the second directory.
    OnlyInB,
}

/// One compared file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The path relative to the build directory, with `/` separators.
    pub path: String,
    pub a: Option<String>,
    pub b: Option<String>,
    pub outcome: Outcome,
}

impl Entry {
    /// `true` when this entry makes the builds not reproducible.
    pub const fn is_problem(&self) -> bool {
        matches!(
            self.outcome,
            Outcome::Differs | Outcome::OnlyInA | Outcome::OnlyInB
        )
    }
}

/// Why `name` may differ between builds, if it is known not to reproduce.
pub fn known_reason(name: &str) -> Option<&'static str> {
    KNOWN_NONDETERMINISTIC
        .iter()
        .find(|(suffix, _)| name.ends_with(suffix))
        .map(|(_, reason)| *reason)
}

/// Compares two `path -> sha256` maps.
pub fn compare_digests(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> Vec<Entry> {
    let mut paths: Vec<&String> = a.keys().chain(b.keys()).collect();
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .map(|path| {
            let (da, db) = (a.get(path).cloned(), b.get(path).cloned());
            let name = path.rsplit('/').next().unwrap_or(path);
            let outcome = match (&da, &db) {
                (Some(x), Some(y)) if x == y => Outcome::Same,
                _ if known_reason(name).is_some() => {
                    Outcome::Known(known_reason(name).unwrap_or_default())
                }
                (Some(_), Some(_)) => Outcome::Differs,
                (Some(_), None) => Outcome::OnlyInA,
                (None, _) => Outcome::OnlyInB,
            };
            Entry {
                path: path.clone(),
                a: da,
                b: db,
                outcome,
            }
        })
        .collect()
}

/// The SHA-256 of every regular file under `dir`, keyed by its relative
/// path with `/` separators. Symbolic links are refused, so the walk cannot
/// leave `dir` or loop.
pub fn digests(dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = std::fs::read_dir(&current)
            .map_err(|e| format!("cannot read {}: {e}", current.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("cannot read {}: {e}", current.display()))?;
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
            if kind.is_symlink() {
                return Err(format!("{}: is a link", path.display()));
            }
            if kind.is_dir() {
                stack.push(path);
                continue;
            }
            let relative = path
                .strip_prefix(dir)
                .map_err(|e| e.to_string())?
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let data =
                std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            out.insert(relative, crate::dist::hex(&Sha256::digest(&data)));
        }
    }
    Ok(out)
}

/// Compares the builds in `a` and `b`. An empty side is an error: a build
/// that wrote nothing proves nothing.
pub fn compare_dirs(a: &Path, b: &Path) -> Result<Vec<Entry>, String> {
    let (da, db) = (digests(a)?, digests(b)?);
    for (dir, map) in [(a, &da), (b, &db)] {
        if map.is_empty() {
            return Err(format!("{}: no files to compare", dir.display()));
        }
    }
    Ok(compare_digests(&da, &db))
}

/// One line per file, for the job log: the outcome, the path and both
/// digests (shortened).
pub fn render(entries: &[Entry]) -> String {
    let short = |d: &Option<String>| {
        d.as_deref()
            .map_or("-", |d| &d[..d.len().min(16)])
            .to_owned()
    };
    entries
        .iter()
        .map(|e| {
            let label = match &e.outcome {
                Outcome::Same => "same".to_owned(),
                Outcome::Differs => "DIFFERS".to_owned(),
                Outcome::Known(reason) => format!("known ({reason})"),
                Outcome::OnlyInA => "ONLY IN A".to_owned(),
                Outcome::OnlyInB => "ONLY IN B".to_owned(),
            };
            format!(
                "{:<16} {:<16} {}  {label}\n",
                short(&e.a),
                short(&e.b),
                e.path
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(items: &[(&str, &str)]) -> BTreeMap<String, String> {
        items
            .iter()
            .map(|(p, d)| ((*p).to_owned(), (*d).to_owned()))
            .collect()
    }

    #[test]
    fn identical_builds_have_no_problems() {
        let a = map(&[("x/pal.exe", "11"), ("sbom/a.cdx.json", "22")]);
        let entries = compare_digests(&a, &a.clone());
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| e.outcome == Outcome::Same));
    }

    #[test]
    fn differences_and_missing_files_are_problems() {
        let a = map(&[("x/pal.exe", "11"), ("only-a", "33")]);
        let b = map(&[("x/pal.exe", "12"), ("only-b", "44")]);
        let entries = compare_digests(&a, &b);
        let outcome = |p: &str| {
            entries
                .iter()
                .find(|e| e.path == p)
                .map(|e| e.outcome.clone())
        };
        assert_eq!(outcome("x/pal.exe"), Some(Outcome::Differs));
        assert_eq!(outcome("only-a"), Some(Outcome::OnlyInA));
        assert_eq!(outcome("only-b"), Some(Outcome::OnlyInB));
        assert_eq!(entries.iter().filter(|e| e.is_problem()).count(), 3);
    }

    #[test]
    fn known_nondeterministic_files_are_not_problems() {
        let a = map(&[
            ("Palisade-0.1.0-x64.msi", "1"),
            ("Palisade-0.1.0-x64.msi.sha256", "2"),
        ]);
        let b = map(&[("Palisade-0.1.0-x64.msi", "3")]);
        let entries = compare_digests(&a, &b);
        assert!(
            entries
                .iter()
                .all(|e| matches!(e.outcome, Outcome::Known(_)))
        );
        assert!(!entries.iter().any(Entry::is_problem));
        // A matching package is still reported as the same.
        let same = compare_digests(&b, &b.clone());
        assert_eq!(same[0].outcome, Outcome::Same);
    }

    #[test]
    fn known_reason_matches_by_suffix_only() {
        assert!(known_reason("Palisade-1.0.0-arm64.msi").is_some());
        assert!(known_reason("pal.exe").is_none());
        assert!(known_reason("msi-notes.txt").is_none());
    }

    #[test]
    fn compares_directories_recursively() {
        let base = tempfile::tempdir().unwrap();
        let (a, b) = (base.path().join("a"), base.path().join("b"));
        for dir in [&a, &b] {
            std::fs::create_dir_all(dir.join("sub")).unwrap();
            std::fs::write(dir.join("sub").join("pal.exe"), b"same").unwrap();
        }
        std::fs::write(a.join("sizes.json"), b"1").unwrap();
        std::fs::write(b.join("sizes.json"), b"2").unwrap();
        let entries = compare_dirs(&a, &b).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].path, "sizes.json");
        assert_eq!(entries[0].outcome, Outcome::Differs);
        assert_eq!(entries[1].path, "sub/pal.exe");
        assert_eq!(entries[1].outcome, Outcome::Same);
        assert!(render(&entries).contains("DIFFERS"));
    }

    #[test]
    fn an_empty_build_is_an_error() {
        let base = tempfile::tempdir().unwrap();
        let (a, b) = (base.path().join("a"), base.path().join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("pal.exe"), b"x").unwrap();
        let error = compare_dirs(&a, &b).unwrap_err();
        assert!(error.contains("no files"), "{error}");
    }
}
