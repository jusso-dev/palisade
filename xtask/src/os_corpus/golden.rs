//! Content-addressed OS observations. Paths and the catalog selected for
//! identical bytes may change across OS images.
use std::{collections::BTreeMap, path::Path};

use serde_json::{Value, json};

/// Keep one native answer per flat SHA-256. Raw path-level answers still live
/// in os-reference.jsonl. Rows arrive in sorted path order from the collector.
pub(super) fn collect<'a>(native: impl Iterator<Item = &'a Value>) -> BTreeMap<String, Value> {
    let mut files = BTreeMap::new();
    for record in native.filter(|r| r.get("error").is_none()) {
        let Some(raw) = record.as_object() else {
            continue;
        };
        let (Some(digest), Some(path)) = (record["sha256"].as_str(), record["path"].as_str())
        else {
            continue;
        };
        files.entry(digest.to_owned()).or_insert_with(|| {
            let mut map = raw.clone();
            map.remove("path");
            map.insert(
                "name".into(),
                json!(path.rsplit(['/', '\\']).next().unwrap_or(path)),
            );
            Value::Object(map)
        });
    }
    files
}

/// A signed APPX with its package family recorded on the same fixture row.
pub(super) fn verified_appx(row: &Value) -> bool {
    row["name"]
        .as_str()
        .and_then(|name| Path::new(name).extension())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("appx"))
        && row["package_verified"] == true
        && row["pfn"]
            .as_str()
            .is_some_and(|pfn| !pfn.trim().is_empty())
}

/// JSON Lines in digest order keeps a changed file to one diff line.
pub(super) fn encode(files: &BTreeMap<String, Value>) -> String {
    let mut output = String::new();
    for row in files.values() {
        output.push_str(&row.to_string());
        output.push('\n');
    }
    output
}

/// Detect a change in byte-derived answers for still-present content. A
/// catalog selection can change when Windows updates, so compare its TBS
/// only for the same leaf thumbprint. Trust is always checked live.
pub(super) fn check(path: &Path, current: &BTreeMap<String, Value>) -> Result<usize, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut found = 0;
    for line in text.lines() {
        let baseline: Value =
            serde_json::from_str(line).map_err(|e| format!("{}: {e}", path.display()))?;
        let sha = baseline["sha256"]
            .as_str()
            .ok_or_else(|| format!("{}: row without SHA-256", path.display()))?;
        let Some(row) = current.get(sha) else {
            continue;
        };
        found += 1;
        for field in [
            "/sha1",
            "/ci/auth_sha1",
            "/ci/auth_sha256",
            "/ci/page_sha1",
            "/ci/page_sha256",
            "/file_ver",
            "/prod_ver",
            "/pfn",
            "/msi",
            "/signer_tbs",
        ] {
            if field == "/signer_tbs" && row["signer_thumb"] != baseline["signer_thumb"] {
                continue;
            }
            let old = baseline.pointer(field).filter(|v| !v.is_null());
            let new = row.pointer(field).filter(|v| !v.is_null());
            if old.zip(new).is_some_and(|(a, b)| a != b) {
                return Err(format!(
                    "{}: {sha} ({}) differs at {field}",
                    path.display(),
                    row["name"]
                ));
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os_corpus::MIN_FILES;
    use std::collections::BTreeSet;

    #[test]
    fn fixture_updates_require_the_package_and_its_identity_on_one_row() {
        let mut row = json!({"name":"Framework.APPX","pfn":"Example_id","package_verified":true});
        assert!(verified_appx(&row));
        row["name"] = json!("tool.exe");
        assert!(!verified_appx(&row));
        row["name"] = json!("Framework.appx");
        row["package_verified"] = json!(false);
        assert!(!verified_appx(&row));
        row["package_verified"] = json!(true);
        for missing in [Value::Null, json!("   ")] {
            row["pfn"] = missing;
            assert!(!verified_appx(&row));
        }
    }

    #[test]
    fn committed_files_are_unique_native_observations_of_every_required_kind() {
        for arch in ["x64", "arm64"] {
            let path =
                crate::workspace_root().join(format!("testdata/os-corpus/windows-{arch}.jsonl"));
            let text = std::fs::read_to_string(&path).unwrap();
            let rows: Vec<Value> = text
                .lines()
                .map(|s| serde_json::from_str(s).unwrap())
                .collect();
            let mut kinds = BTreeSet::new();
            let mut previous = "";
            for row in &rows {
                let sha = row["sha256"].as_str().unwrap();
                assert!(sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()));
                assert!(
                    sha > previous,
                    "{arch}: unordered or duplicate digest {sha}"
                );
                previous = sha;
                let name = row["name"].as_str().unwrap();
                assert!(!name.contains(['/', '\\']));
                kinds.insert(name.rsplit('.').next().unwrap().to_ascii_lowercase());
            }
            assert!(rows.len() >= MIN_FILES);
            assert!(
                ["exe", "dll", "sys", "psm1", "msi", "appx"]
                    .iter()
                    .all(|kind| kinds.contains(*kind))
            );
            assert!(rows.iter().any(verified_appx));
            assert!(rows.iter().any(|r| r["msi"]["PackageCode"].is_string()));
            let editor = rows
                .iter()
                .find(|r| {
                    r["name"]
                        .as_str()
                        .unwrap()
                        .eq_ignore_ascii_case("notepad.exe")
                })
                .unwrap();
            assert_eq!(editor["sig_type"], "Catalog");
            assert!(editor["ci"]["auth_sha256"].is_string() && editor["signer_tbs"].is_string());
        }
    }
}
