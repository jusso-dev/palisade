//! Which OS files the corpus holds (#331).
//!
//! Each [`Category`] names folders, extensions and a quota. Its candidates
//! are listed in name order and the quota is spread evenly over them, so the
//! picks cover the whole folder rather than its first letters, and the same
//! image gives the same corpus. A file is picked once, by the first category
//! that lists it. Categories that come up short (a folder the image does not
//! have, such as `SysArm32` on x64) are made up from the System32 DLLs left
//! over, up to [`TARGET`].

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Where a category's folders are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    /// `%SystemRoot%`.
    Windir,
    /// `%ProgramFiles%`.
    ProgramFiles,
}

/// One kind of file in the corpus.
#[derive(Debug)]
pub struct Category {
    /// Its name in the report.
    pub name: &'static str,
    /// What its folders are relative to.
    pub base: Base,
    /// Its folders. A missing folder adds nothing.
    pub dirs: &'static [&'static str],
    /// The extensions it takes, lower case.
    pub exts: &'static [&'static str],
    /// How many folder levels below each folder are listed (0: the folder
    /// only).
    pub depth: usize,
    /// How many files it contributes.
    pub quota: usize,
}

/// The category that makes up for short ones.
pub const TOP_UP: &str = "system32-dll";

/// The corpus, in report order.
pub const CATEGORIES: &[Category] = &[
    Category {
        name: "system32-exe",
        base: Base::Windir,
        dirs: &["System32"],
        exts: &["exe"],
        depth: 0,
        quota: 70,
    },
    Category {
        name: TOP_UP,
        base: Base::Windir,
        dirs: &["System32"],
        exts: &["dll"],
        depth: 0,
        quota: 140,
    },
    Category {
        name: "system32-other-pe",
        base: Base::Windir,
        dirs: &["System32"],
        exts: &["cpl", "ocx", "scr", "drv", "ax", "tsp", "efi"],
        depth: 0,
        quota: 20,
    },
    Category {
        name: "wow64",
        base: Base::Windir,
        dirs: &["SysWOW64", "SysArm32"],
        exts: &["exe", "dll"],
        depth: 0,
        quota: 60,
    },
    Category {
        name: "drivers",
        base: Base::Windir,
        dirs: &["System32\\drivers"],
        exts: &["sys"],
        depth: 0,
        quota: 60,
    },
    Category {
        name: "driver-store",
        base: Base::Windir,
        dirs: &["System32\\DriverStore\\FileRepository"],
        exts: &["sys", "dll"],
        depth: 2,
        quota: 20,
    },
    Category {
        name: "mui",
        base: Base::Windir,
        dirs: &["System32\\en-US"],
        exts: &["mui"],
        depth: 0,
        quota: 30,
    },
    Category {
        name: "scripts",
        base: Base::Windir,
        dirs: &["System32\\WindowsPowerShell\\v1.0"],
        exts: &["ps1", "psm1", "psd1", "ps1xml"],
        depth: 4,
        quota: 40,
    },
    Category {
        name: "installers",
        base: Base::Windir,
        dirs: &["Installer"],
        exts: &["msi", "msp"],
        depth: 0,
        quota: 20,
    },
    Category {
        name: "packaged-apps",
        base: Base::Windir,
        dirs: &["SystemApps"],
        exts: &["exe", "dll"],
        depth: 3,
        quota: 25,
    },
    Category {
        name: "packaged-apps-store",
        base: Base::ProgramFiles,
        dirs: &["WindowsApps"],
        exts: &["exe", "dll"],
        depth: 3,
        quota: 15,
    },
    Category {
        name: "windows-root",
        base: Base::Windir,
        dirs: &[""],
        exts: &["exe"],
        depth: 0,
        quota: 10,
    },
    Category {
        name: "program-files",
        base: Base::ProgramFiles,
        dirs: &[""],
        exts: &["exe", "dll"],
        depth: 3,
        quota: 40,
    },
];

/// The corpus size aimed for.
pub const TARGET: usize = 550;
/// Larger files are left out, to bound the run time.
pub const MAX_SIZE: u64 = 64 * 1024 * 1024;
/// The most files one category's listing looks at.
const MAX_LISTED: usize = 200_000;

/// `n` items spread evenly over `items`, in order. All of them when there
/// are no more than `n`.
pub fn spread<T: Clone>(items: &[T], n: usize) -> Vec<T> {
    if n >= items.len() {
        return items.to_vec();
    }
    (0..n)
        .filter_map(|i| items.get(i * items.len() / n).cloned())
        .collect()
}

/// The picks, as `(category, path)`: each category's quota spread over its
/// candidates not already picked, then the shortfall from [`TOP_UP`]'s
/// leftovers. `candidates` holds `(category, sorted paths, quota)`.
pub fn plan(
    candidates: &[(&'static str, Vec<PathBuf>, usize)],
    target: usize,
) -> Vec<(&'static str, PathBuf)> {
    let key = |p: &Path| p.to_string_lossy().to_lowercase();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (name, paths, quota) in candidates {
        let fresh: Vec<PathBuf> = paths
            .iter()
            .filter(|p| !seen.contains(&key(p)))
            .cloned()
            .collect();
        for p in spread(&fresh, *quota) {
            seen.insert(key(&p));
            out.push((*name, p));
        }
    }
    let short = target.saturating_sub(out.len());
    if short > 0
        && let Some((name, paths, _)) = candidates.iter().find(|(n, _, _)| *n == TOP_UP)
    {
        let left: Vec<PathBuf> = paths
            .iter()
            .filter(|p| !seen.contains(&key(p)))
            .cloned()
            .collect();
        out.extend(spread(&left, short).into_iter().map(|p| (*name, p)));
    }
    out
}

/// The regular files under `dir`, `depth` levels down, whose extension is
/// one of `exts` and whose size is 1 byte to [`MAX_SIZE`], in name order.
/// Folders that cannot be listed are skipped and counted.
pub fn list(dir: &Path, exts: &[&str], depth: usize) -> (Vec<PathBuf>, usize) {
    let mut files = Vec::new();
    let mut unreadable = 0;
    let mut stack = vec![(dir.to_path_buf(), 0_usize)];
    let mut looked = 0_usize;
    while let Some((d, level)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            unreadable += 1;
            continue;
        };
        for entry in entries.flatten() {
            looked += 1;
            if looked > MAX_LISTED {
                break;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                if level < depth {
                    stack.push((path, level + 1));
                }
            } else if meta.is_file() && (1..=MAX_SIZE).contains(&meta.len()) && has_ext(&path, exts)
            {
                files.push(path);
            }
        }
    }
    files.sort();
    (files, unreadable)
}

fn has_ext(path: &Path, exts: &[&str]) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| exts.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(prefix: &str, n: usize) -> Vec<PathBuf> {
        (0..n)
            .map(|i| PathBuf::from(format!("{prefix}{i:03}")))
            .collect()
    }

    #[test]
    fn spread_covers_the_whole_listing() {
        let items: Vec<usize> = (0..100).collect();
        assert_eq!(spread(&items, 4), [0, 25, 50, 75]);
        assert_eq!(spread(&items[..3], 10), [0, 1, 2]);
        assert!(spread(&items, 0).is_empty());
    }

    #[test]
    fn a_file_is_picked_once_and_short_categories_are_topped_up() {
        let dll = paths("dll", 50);
        let candidates = vec![
            ("a", paths("exe", 5), 10),
            (TOP_UP, dll.clone(), 10),
            // The same folder again: only files not picked yet.
            ("again", dll, 10),
            ("missing", Vec::new(), 10),
        ];
        let picks = plan(&candidates, 40);
        assert_eq!(picks.len(), 40);
        let mut unique: Vec<_> = picks.iter().map(|(_, p)| p.clone()).collect();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), 40);
        assert_eq!(picks.iter().filter(|(c, _)| *c == "a").count(), 5);
        assert_eq!(picks.iter().filter(|(c, _)| *c == "again").count(), 10);
        // 10 of its own, then the 15 short of the target.
        assert_eq!(picks.iter().filter(|(c, _)| *c == TOP_UP).count(), 25);
    }

    #[test]
    fn the_top_up_stops_when_nothing_is_left() {
        let candidates = vec![(TOP_UP, paths("dll", 12), 10)];
        assert_eq!(plan(&candidates, 500).len(), 12);
    }

    #[test]
    fn the_planned_corpus_reaches_the_target() {
        let total: usize = CATEGORIES.iter().map(|c| c.quota).sum();
        assert!(total >= TARGET, "{total}");
        assert!(CATEGORIES.iter().any(|c| c.name == TOP_UP));
    }

    #[test]
    fn listing_filters_by_extension_size_and_depth() {
        let dir = std::env::temp_dir().join(format!("xtask-os-corpus-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub/deeper")).unwrap();
        std::fs::write(dir.join("b.DLL"), b"x").unwrap();
        std::fs::write(dir.join("a.exe"), b"x").unwrap();
        std::fs::write(dir.join("empty.exe"), b"").unwrap();
        std::fs::write(dir.join("note.txt"), b"x").unwrap();
        std::fs::write(dir.join("sub/c.exe"), b"x").unwrap();
        std::fs::write(dir.join("sub/deeper/d.exe"), b"x").unwrap();
        let names = |depth| {
            list(&dir, &["exe", "dll"], depth)
                .0
                .iter()
                .map(|p| {
                    p.strip_prefix(&dir)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/")
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(names(0), ["a.exe", "b.DLL"]);
        assert_eq!(names(1), ["a.exe", "b.DLL", "sub/c.exe"]);
        assert_eq!(names(2).len(), 4);
        assert_eq!(list(&dir.join("absent"), &["exe"], 0), (Vec::new(), 1));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
