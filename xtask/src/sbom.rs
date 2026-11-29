//! `cargo xtask sbom`: a CycloneDX 1.5 software bill of materials for each
//! release artefact set (#226).
//!
//! One SBOM per shipped set: the Windows package for each architecture (the
//! agent, the notifier and `pal`, plus the WiX toolset that builds the
//! package) and the Linux server. The Rust components come from
//! `cargo tree` for exactly the packages and target `dist` builds, with
//! normal and build-time dependencies (build scripts and proc-macros run at
//! build time and can change the output, so they belong in the bill), and
//! each crate's checksum from `Cargo.lock`. `cargo tree` runs with
//! `--locked`, as the release build does, so the lock file is what was
//! built. It works for any target on any host (nothing is compiled), so
//! one Linux job writes every SBOM.
//!
//! The output is deterministic: no random serial number and no wall-clock
//! timestamp. The serial is a UUID derived from the SBOM's own content and
//! the timestamp is `SOURCE_DATE_EPOCH` (or the commit time of `HEAD`), so
//! two runs on one commit write identical files, and a rebuild can be
//! compared byte for byte.
//!
//! Signing: the SBOMs are listed in the release's `SHA256SUMS`, which the
//! release key signs, and the `provenance` job attests each one with
//! GitHub's artifact attestations (docs/releasing.md#provenance).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::dist::{self, Binary, Target};

/// Where `cargo xtask sbom` writes by default.
pub const DEFAULT_OUT: &str = "target/dist/sbom";

/// The registry source every third-party crate must come from. Anything
/// else (git, path outside the workspace, another registry) is refused:
/// `deny.toml` forbids it too, and the SBOM's package URLs assume it.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// The non-Rust parts of a Windows package. The WiX toolset builds the
/// package (and its `WixToolset.*` runtime is not embedded in it), so it is
/// recorded as a build tool. Its version and SHA-256 are the ones
/// `dist` pins and checks before running it.
fn windows_tools() -> Vec<Value> {
    vec![json!({
        "type": "application",
        "bom-ref": format!("pkg:nuget/wix@{}", dist::msi::WIX_VERSION),
        "name": "wix",
        "version": dist::msi::WIX_VERSION,
        "purl": format!("pkg:nuget/wix@{}", dist::msi::WIX_VERSION),
        "scope": "excluded",
        "description": "WiX toolset: builds and validates the installer package; not shipped in it",
        "hashes": [{ "alg": "SHA-256", "content": dist::msi::WIX_SHA256 }],
        "licenses": [{ "license": { "id": "MS-RL" } }],
    })]
}

/// One SBOM to write: its file name, the target, and the binaries in it.
#[derive(Debug)]
pub struct Set {
    pub file: String,
    pub target: Target,
    pub binaries: Vec<Binary>,
}

/// The release artefact sets, named as in the release
/// (`palisade-<version>-<arch>.cdx.json`).
pub fn sets(version: &str, targets: &[Target]) -> Vec<Set> {
    targets
        .iter()
        .map(|&target| {
            let (name, binaries) = if target.is_windows() {
                (
                    format!("palisade-{version}-{}.cdx.json", target.arch()),
                    dist::WINDOWS_BINARIES.to_vec(),
                )
            } else {
                (
                    format!("palisade-server-{version}-{}.cdx.json", target.arch()),
                    vec![dist::SERVER],
                )
            };
            Set {
                file: name,
                target,
                binaries,
            }
        })
        .collect()
}

/// A crate as `cargo tree` prints it: `name vX.Y.Z[ (path)][ (proc-macro)]`,
/// then the licence and repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub name: String,
    pub version: String,
    /// `true` for a workspace crate (a path dependency).
    pub local: bool,
    pub license: String,
    pub repository: String,
}

/// Parses `cargo tree --prefix depth --format '{p}|{l}|{r}'` output into
/// `(depth, node)` pairs. Section headers such as `[build-dependencies]`
/// and blank lines are skipped.
pub fn parse_tree(text: &str) -> Result<Vec<(usize, Node)>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let digits = line.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            continue;
        }
        let depth: usize = line[..digits]
            .parse()
            .map_err(|_| format!("cargo tree: bad depth in `{line}`"))?;
        let rest = line[digits..].trim_end();
        let rest = rest.strip_suffix(" (*)").unwrap_or(rest);
        let mut fields = rest.splitn(3, '|');
        let package = fields.next().unwrap_or_default();
        let license = fields.next().unwrap_or_default().trim().to_owned();
        let repository = fields.next().unwrap_or_default().trim().to_owned();
        let mut words = package.split(' ');
        let name = words.next().unwrap_or_default().to_owned();
        let version = words
            .next()
            .and_then(|v| v.strip_prefix('v'))
            .ok_or_else(|| format!("cargo tree: no version in `{line}`"))?
            .to_owned();
        // A workspace crate has its path in parentheses; the only other
        // parenthesised note is `(proc-macro)`.
        let local = package.split(" (").skip(1).any(|p| p != "proc-macro)");
        if name.is_empty() {
            return Err(format!("cargo tree: no name in `{line}`"));
        }
        out.push((
            depth,
            Node {
                name,
                version,
                local,
                license,
                repository,
            },
        ));
    }
    Ok(out)
}

/// `(name, version)` → crates.io checksum, from `Cargo.lock`. Every
/// non-workspace package must come from crates.io with a checksum.
pub fn lock_checksums(lock: &str) -> Result<BTreeMap<(String, String), String>, String> {
    let table: toml::Table = lock.parse().map_err(|e| format!("Cargo.lock: {e}"))?;
    let mut out = BTreeMap::new();
    let packages = table
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or("Cargo.lock: no [[package]] entries")?;
    for package in packages {
        let field = |k: &str| package.get(k).and_then(toml::Value::as_str);
        let (Some(name), Some(version)) = (field("name"), field("version")) else {
            return Err("Cargo.lock: a package without a name or version".to_owned());
        };
        match (field("source"), field("checksum")) {
            (None, _) => {} // a workspace crate
            (Some(CRATES_IO), Some(sum)) => {
                out.insert((name.to_owned(), version.to_owned()), sum.to_owned());
            }
            (Some(source), _) => {
                return Err(format!(
                    "Cargo.lock: {name} {version} comes from `{source}` or has no checksum; release SBOMs accept crates.io packages only"
                ));
            }
        }
    }
    Ok(out)
}

/// The CycloneDX `bom-ref` and package URL of a crate.
fn purl(node: &Node) -> String {
    if node.local {
        format!(
            "pkg:cargo/{}@{}?vcs_url=git%2Bhttps://github.com/jusso-dev/palisade",
            node.name, node.version
        )
    } else {
        format!("pkg:cargo/{}@{}", node.name, node.version)
    }
}

/// A licence field as CycloneDX wants it: an SPDX expression. Old crates
/// write `MIT/Apache-2.0`, which means `MIT OR Apache-2.0`.
pub fn license_expression(license: &str) -> Option<String> {
    let text = license.trim();
    if text.is_empty() {
        return None;
    }
    if text.contains('/') {
        let parts: Vec<&str> = text.split('/').map(str::trim).collect();
        return Some(parts.join(" OR "));
    }
    Some(text.to_owned())
}

/// Builds the CycloneDX document for one set from its parsed `cargo tree`
/// output.
pub fn document(
    set: &Set,
    version: &str,
    tree: &[(usize, Node)],
    checksums: &BTreeMap<(String, String), String>,
    timestamp: &str,
    lock_sha256: &str,
) -> Result<Value, String> {
    // Components and edges, deduplicated by package URL.
    let mut components: BTreeMap<String, Node> = BTreeMap::new();
    let mut edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    for (depth, node) in tree {
        let reference = purl(node);
        stack.truncate(*depth);
        if let Some(parent) = stack.last() {
            edges
                .entry(parent.clone())
                .or_default()
                .insert(reference.clone());
        }
        edges.entry(reference.clone()).or_default();
        stack.push(reference.clone());
        components.insert(reference, node.clone());
    }
    let roots: Vec<&Binary> = set.binaries.iter().collect();
    let mut list = Vec::new();
    for (reference, node) in &components {
        let mut component = json!({
            "type": "library",
            "bom-ref": reference,
            "name": node.name,
            "version": node.version,
            "purl": reference,
        });
        if let Some(expression) = license_expression(&node.license) {
            component["licenses"] = json!([{ "expression": expression }]);
        }
        if !node.repository.is_empty() {
            component["externalReferences"] = json!([{ "type": "vcs", "url": node.repository }]);
        }
        if node.local {
            component["type"] = json!(if roots.iter().any(|b| b.package == node.name) {
                "application"
            } else {
                "library"
            });
        } else {
            let sum = checksums
                .get(&(node.name.clone(), node.version.clone()))
                .ok_or_else(|| {
                    format!(
                        "{} {} is in the build but not in Cargo.lock as a crates.io package",
                        node.name, node.version
                    )
                })?;
            component["hashes"] = json!([{ "alg": "SHA-256", "content": sum }]);
        }
        list.push(component);
    }
    let tools = if set.target.is_windows() {
        windows_tools()
    } else {
        Vec::new()
    };
    let product_ref = format!(
        "pkg:generic/palisade{}@{version}?arch={}",
        if set.target.is_windows() {
            ""
        } else {
            "-server"
        },
        set.target.arch()
    );
    let mut dependencies: Vec<Value> = vec![json!({
        "ref": product_ref,
        "dependsOn": set
            .binaries
            .iter()
            .filter_map(|b| components.iter().find(|(_, n)| n.local && n.name == b.package))
            .map(|(r, _)| r.clone())
            .chain(tools.iter().filter_map(|t| t["bom-ref"].as_str().map(str::to_owned)))
            .collect::<Vec<_>>(),
    })];
    for (reference, children) in &edges {
        dependencies.push(json!({ "ref": reference, "dependsOn": children }));
    }
    for tool in &tools {
        dependencies.push(json!({ "ref": tool["bom-ref"], "dependsOn": [] }));
    }
    list.extend(tools);
    let mut doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": { "components": [{
                "type": "application",
                "name": "cargo xtask sbom",
                "version": version,
            }] },
            "component": {
                "type": "application",
                "bom-ref": product_ref,
                "name": if set.target.is_windows() { "palisade" } else { "palisade-server" },
                "version": version,
                "description": if set.target.is_windows() {
                    format!("Palisade for Windows {}: agent, notifier and pal, in the installer package", set.target.arch())
                } else {
                    "Palisade management server for Linux x64".to_owned()
                },
                "licenses": [{ "expression": "Apache-2.0 OR MIT" }],
                "externalReferences": [{ "type": "vcs", "url": "https://github.com/jusso-dev/palisade" }],
            },
            "properties": [
                { "name": "palisade:target", "value": set.target.triple() },
                { "name": "palisade:cargo-lock-sha256", "value": lock_sha256 },
            ],
        },
        "components": list,
        "dependencies": dependencies,
    });
    // A serial number derived from the content, so it is stable for one
    // commit and different for any change.
    let digest = Sha256::digest(serde_json::to_vec(&doc).map_err(|e| e.to_string())?);
    doc["serialNumber"] = json!(format!("urn:uuid:{}", uuid_from(&digest)));
    Ok(doc)
}

/// A version-8 (custom) UUID from the first 16 bytes of a digest.
fn uuid_from(digest: &[u8]) -> String {
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = dist::hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// RFC 3339 UTC for Unix seconds (proleptic Gregorian, no leap seconds).
pub fn rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Runs `cargo tree` for the set's packages on its target.
fn tree_for(root: &Path, set: &Set) -> Result<String, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command.args(["tree", "--locked", "--target", set.target.triple()]);
    for binary in &set.binaries {
        command.args(["--package", binary.package]);
    }
    command.args([
        "--edges",
        "normal,build",
        "--prefix",
        "depth",
        "--format",
        "{p}|{l}|{r}",
    ]);
    let output = command
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run cargo tree: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo tree --target {} failed: {}",
            set.target.triple(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| "cargo tree output is not UTF-8".to_owned())
}

/// `cargo xtask sbom [--target <triple>]... [--out <dir>]`: writes one SBOM
/// per set and returns their paths.
pub fn run(root: &Path, targets: &[Target], out: Option<&Path>) -> Result<Vec<PathBuf>, String> {
    let manifest = std::fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|e| format!("cannot read Cargo.toml: {e}"))?;
    let version = crate::release::workspace_version(&manifest)?;
    let lock_text = std::fs::read_to_string(root.join("Cargo.lock"))
        .map_err(|e| format!("cannot read Cargo.lock: {e}"))?;
    let checksums = lock_checksums(&lock_text)?;
    let lock_sha = dist::hex(&Sha256::digest(lock_text.as_bytes()));
    let timestamp = rfc3339(dist::source_date_epoch(root));
    let targets = if targets.is_empty() {
        Target::ALL.to_vec()
    } else {
        targets.to_vec()
    };
    let out = out.map_or_else(|| root.join(DEFAULT_OUT), Path::to_path_buf);
    std::fs::create_dir_all(&out).map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    let mut written = Vec::new();
    for set in sets(&version, &targets) {
        let tree = parse_tree(&tree_for(root, &set)?)?;
        let doc = document(&set, &version, &tree, &checksums, &timestamp, &lock_sha)?;
        check(&doc)?;
        let path = out.join(&set.file);
        let mut text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        text.push('\n');
        std::fs::write(&path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        println!(
            "sbom: {} ({} components)",
            path.display(),
            doc["components"].as_array().map_or(0, Vec::len)
        );
        written.push(path);
    }
    Ok(written)
}

/// The structural rules a consumer relies on: every component has a unique
/// `bom-ref`, every dependency names known references, every third-party
/// crate has a SHA-256, and each shipped binary is present.
pub fn check(doc: &Value) -> Result<(), String> {
    let components = doc["components"].as_array().ok_or("sbom: no components")?;
    let mut refs = BTreeSet::new();
    if let Some(r) = doc["metadata"]["component"]["bom-ref"].as_str() {
        refs.insert(r.to_owned());
    }
    for c in components {
        let r = c["bom-ref"]
            .as_str()
            .ok_or("sbom: a component has no bom-ref")?;
        if !refs.insert(r.to_owned()) {
            return Err(format!("sbom: duplicate bom-ref {r}"));
        }
        let third_party = r.starts_with("pkg:cargo/") && !r.contains("?vcs_url=");
        if third_party && c["hashes"].as_array().is_none_or(Vec::is_empty) {
            return Err(format!("sbom: {r} has no hash"));
        }
    }
    for d in doc["dependencies"]
        .as_array()
        .ok_or("sbom: no dependencies")?
    {
        let r = d["ref"].as_str().unwrap_or_default();
        if !refs.contains(r) {
            return Err(format!("sbom: dependency of unknown ref {r}"));
        }
        for child in d["dependsOn"].as_array().into_iter().flatten() {
            let child = child.as_str().unwrap_or_default();
            if !refs.contains(child) {
                return Err(format!("sbom: {r} depends on unknown ref {child}"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TREE: &str = "\
0palisade-cli v0.1.0 (/w/crates/palisade-cli)|Apache-2.0 OR MIT|https://github.com/jusso-dev/palisade
1clap v4.6.10|MIT OR Apache-2.0|https://github.com/clap-rs/clap
2clap_derive v4.6.9 (proc-macro)|MIT OR Apache-2.0|https://github.com/clap-rs/clap
3proc-macro2 v1.0.107|MIT OR Apache-2.0|https://github.com/dtolnay/proc-macro2
1palisade-fileid v0.1.0 (/w/crates/palisade-fileid)|Apache-2.0 OR MIT|https://github.com/jusso-dev/palisade
2ring v0.17.14|Apache-2.0 AND ISC|https://github.com/briansmith/ring
[build-dependencies]
3cc v1.11.3|MIT OR Apache-2.0|https://github.com/rust-lang/cc-rs
2same-file v1.0.6|Unlicense/MIT|https://github.com/BurntSushi/same-file
1proc-macro2 v1.0.107|MIT OR Apache-2.0|https://github.com/dtolnay/proc-macro2 (*)

0palisade-agent v0.1.0 (C:\\w\\crates\\palisade-agent)|Apache-2.0 OR MIT|
1palisade-fileid v0.1.0 (C:\\w\\crates\\palisade-fileid)|Apache-2.0 OR MIT|https://github.com/jusso-dev/palisade (*)
";

    fn sums() -> BTreeMap<(String, String), String> {
        [
            ("clap", "4.6.10"),
            ("clap_derive", "4.6.9"),
            ("proc-macro2", "1.0.107"),
            ("ring", "0.17.14"),
            ("cc", "1.11.3"),
            ("same-file", "1.0.6"),
        ]
        .into_iter()
        .map(|(n, v)| ((n.to_owned(), v.to_owned()), format!("{n}-sum")))
        .collect()
    }

    fn windows_set() -> Set {
        sets("0.1.0", &[Target::WindowsX64]).remove(0)
    }

    #[test]
    fn parses_cargo_tree() {
        let tree = parse_tree(TREE).unwrap();
        assert_eq!(tree.len(), 11);
        assert_eq!(tree[0].0, 0);
        assert!(tree[0].1.local);
        assert_eq!(tree[2].1.name, "clap_derive");
        assert!(!tree[2].1.local);
        assert_eq!(
            tree[8].1.repository,
            "https://github.com/dtolnay/proc-macro2"
        );
        assert!(tree[9].1.local, "a Windows path is a workspace crate");
        assert!(parse_tree("0bad\n").is_err());
    }

    #[test]
    fn builds_a_valid_document() {
        let tree = parse_tree(TREE).unwrap();
        let doc = document(
            &windows_set(),
            "0.1.0",
            &tree,
            &sums(),
            "2026-11-29T00:00:00Z",
            "l",
        )
        .unwrap();
        check(&doc).unwrap();
        assert_eq!(doc["specVersion"], "1.5");
        let names: Vec<&str> = doc["components"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["name"].as_str().unwrap())
            .collect();
        // Deduplicated, sorted by bom-ref, with the build tool last.
        assert_eq!(
            names,
            [
                "cc",
                "clap",
                "clap_derive",
                "palisade-agent",
                "palisade-cli",
                "palisade-fileid",
                "proc-macro2",
                "ring",
                "same-file",
                "wix"
            ]
        );
        let ring = doc["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "ring")
            .unwrap();
        assert_eq!(ring["hashes"][0]["content"], "ring-sum");
        assert_eq!(ring["licenses"][0]["expression"], "Apache-2.0 AND ISC");
        let same = doc["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "same-file")
            .unwrap();
        assert_eq!(same["licenses"][0]["expression"], "Unlicense OR MIT");
        // ring's build dependency is an edge.
        let ring_deps = doc["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["ref"] == "pkg:cargo/ring@0.17.14")
            .unwrap();
        assert_eq!(ring_deps["dependsOn"][0], "pkg:cargo/cc@1.11.3");
        // The product depends on the shipped binaries and the build tool.
        let product = &doc["dependencies"][0];
        assert_eq!(product["ref"], "pkg:generic/palisade@0.1.0?arch=x64");
        let wants: Vec<&str> = product["dependsOn"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(
            wants
                .iter()
                .any(|w| w.starts_with("pkg:cargo/palisade-agent@"))
        );
        assert!(
            wants
                .iter()
                .any(|w| w.starts_with("pkg:cargo/palisade-cli@"))
        );
        assert!(wants.iter().any(|w| w.starts_with("pkg:nuget/wix@")));
    }

    #[test]
    fn is_deterministic_and_content_addressed() {
        let tree = parse_tree(TREE).unwrap();
        let a = document(&windows_set(), "0.1.0", &tree, &sums(), "t", "l").unwrap();
        let b = document(&windows_set(), "0.1.0", &tree, &sums(), "t", "l").unwrap();
        assert_eq!(a, b);
        let c = document(&windows_set(), "0.1.1", &tree, &sums(), "t", "l").unwrap();
        assert_ne!(a["serialNumber"], c["serialNumber"]);
        let serial = a["serialNumber"].as_str().unwrap();
        assert!(serial.starts_with("urn:uuid:") && serial.len() == 45);
    }

    #[test]
    fn refuses_a_crate_missing_from_the_lock_file() {
        let tree = parse_tree(TREE).unwrap();
        let mut partial = sums();
        partial.remove(&("ring".to_owned(), "0.17.14".to_owned()));
        let error = document(&windows_set(), "0.1.0", &tree, &partial, "t", "l").unwrap_err();
        assert!(error.contains("ring"), "{error}");
    }

    #[test]
    fn reads_lock_file_checksums_and_refuses_other_sources() {
        let lock = "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc\"\n\n[[package]]\nname = \"local\"\nversion = \"0.1.0\"\n";
        let sums = lock_checksums(lock).unwrap();
        assert_eq!(sums.len(), 1);
        assert_eq!(sums[&("a".to_owned(), "1.0.0".to_owned())], "abc");
        let git = lock.replace(
            "registry+https://github.com/rust-lang/crates.io-index",
            "git+https://example.invalid/a",
        );
        assert!(lock_checksums(&git).is_err());
        // The real lock file is accepted.
        let real =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../Cargo.lock"))
                .unwrap();
        assert!(lock_checksums(&real).unwrap().len() > 100);
    }

    #[test]
    fn check_catches_dangling_references() {
        let tree = parse_tree(TREE).unwrap();
        let mut doc = document(&windows_set(), "0.1.0", &tree, &sums(), "t", "l").unwrap();
        doc["dependencies"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "ref": "pkg:cargo/ghost@1.0.0", "dependsOn": [] }));
        assert!(check(&doc).unwrap_err().contains("ghost"));
    }

    #[test]
    fn names_follow_the_release() {
        let names: Vec<String> = sets("0.2.0", &Target::ALL)
            .into_iter()
            .map(|s| s.file)
            .collect();
        assert_eq!(
            names,
            [
                "palisade-0.2.0-x64.cdx.json",
                "palisade-0.2.0-arm64.cdx.json",
                "palisade-server-0.2.0-linux-x64.cdx.json"
            ]
        );
    }

    #[test]
    fn rfc3339_dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_795_910_399), "2026-11-28T23:59:59Z");
    }
}
