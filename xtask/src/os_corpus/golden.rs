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

/// Ensure an unavailable oracle does not silently remove an applicable
/// comparison from a corpus run.
pub(super) fn complete_reference(os: &Value, fid: &Value) -> Result<(), &'static str> {
    let observed = |r: &Value, field: &str| r[field].as_str().is_some_and(|v| !v.is_empty());
    if !["sha1", "sha256", "file_ver", "prod_ver", "sig_status"]
        .iter()
        .all(|f| observed(os, f))
    {
        return Err("missing native hash, version or signature observation");
    }
    if os.get("is_pe").is_some()
        && (!["md5", "sha384", "sha512"].iter().all(|f| observed(os, f))
            || !os["has_fixed_version"].is_boolean())
    {
        return Err("missing native flat digest or fixed-version presence");
    }
    if observed(os, "signer_thumb") && !observed(os, "signer_tbs") {
        return Err("missing TBS hash of the native signer");
    }
    if (os["is_pe"] == true
        || os["ci"].is_object()
        || fid.pointer("/hashes/value/authenticode/status") == Some(&json!("computed")))
        && !["auth_sha1", "auth_sha256", "page_sha1", "page_sha256"]
            .iter()
            .all(|f| observed(&os["ci"], f))
    {
        return Err("missing native PE Authenticode or page hash");
    }
    if os["path"]
        .as_str()
        .and_then(|path| Path::new(path).extension())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("msi"))
        && !os["msi"].is_object()
    {
        return Err("missing Windows Installer property table");
    }
    Ok(())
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
            "/md5",
            "/sha384",
            "/sha512",
            "/ci/auth_sha1",
            "/ci/auth_sha256",
            "/ci/page_sha1",
            "/ci/page_sha256",
            "/is_pe",
            "/has_fixed_version",
            "/base_version",
            "/file_ver",
            "/prod_ver",
            "/pfn",
            "/msi",
            "/signer_tbs",
            "/original",
            "/company",
            "/product",
            "/description",
            "/internal",
        ] {
            if field == "/base_version" && row["has_mui"] != true {
                continue;
            }
            if matches!(
                field,
                "/original" | "/company" | "/product" | "/description" | "/internal"
            ) && (baseline["has_mui"] == true || row["has_mui"] == true)
            {
                // The OS can select a different language satellite for identical bytes.
                continue;
            }
            if field == "/signer_tbs" && row["signer_thumb"] != baseline["signer_thumb"] {
                continue;
            }
            let old = baseline.pointer(field).filter(|v| !v.is_null());
            let new = row.pointer(field).filter(|v| !v.is_null());
            // A previously observed value must still be available for the
            // same content. A new field may first appear after an oracle update.
            if old.is_some() && old != new {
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
    fn recurring_contents_must_retain_observed_values() {
        let path = crate::workspace_root().join("testdata/os-corpus/windows-x64.jsonl");
        let text = std::fs::read_to_string(&path).unwrap();
        let mut editor = text
            .lines()
            .map(|s| serde_json::from_str::<Value>(s).unwrap())
            .find(|r| {
                r["name"]
                    .as_str()
                    .unwrap()
                    .eq_ignore_ascii_case("notepad.exe")
            })
            .unwrap();
        let sha = editor["sha256"].as_str().unwrap().to_owned();
        let snapshot = |r: &Value| BTreeMap::from([(sha.clone(), r.clone())]);
        assert_eq!(check(&path, &snapshot(&editor)), Ok(1));
        editor["ci"]["page_sha256"] = Value::Null;
        assert!(
            check(&path, &snapshot(&editor))
                .unwrap_err()
                .contains("/ci/page_sha256")
        );
    }

    #[test]
    fn incomplete_sources_fail_even_for_new_files() {
        let mut os = json!({"path":"example.dll","sha1":"01", "sha256":"02", "file_ver":"0.0.0.0", "prod_ver":"0.0.0.0", "sig_status":"NotSigned"});
        assert_eq!(complete_reference(&os, &Value::Null), Ok(()));
        os["is_pe"] = json!(true);
        assert!(
            complete_reference(&os, &Value::Null)
                .unwrap_err()
                .contains("flat")
        );
        os["md5"] = json!("a");
        os["sha384"] = json!("b");
        os["sha512"] = json!("c");
        os["has_fixed_version"] = json!(false);
        assert!(
            complete_reference(&os, &Value::Null)
                .unwrap_err()
                .contains("PE")
        );
        os["ci"] = json!({"auth_sha1":"a", "auth_sha256":"b", "page_sha1":"c", "page_sha256":"d"});
        assert_eq!(complete_reference(&os, &Value::Null), Ok(()));
        os["signer_thumb"] = json!("01");
        assert!(
            complete_reference(&os, &Value::Null)
                .unwrap_err()
                .contains("TBS")
        );
        os["signer_tbs"] = json!("02");
        os["path"] = json!("example.msi");
        assert!(
            complete_reference(&os, &Value::Null)
                .unwrap_err()
                .contains("Installer")
        );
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
                let mut native = row.clone();
                native["path"] = row["name"].clone();
                complete_reference(&native, &Value::Null).unwrap();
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
