//! Reconcile historically observed policy activations with current machine
//! membership. A local policy file does not prove that the kernel loaded it.
use super::inventory::MAX_POLICIES;
use palisade_proto::comms::health::{
    NativeActivation, NativePolicy, NativePolicyInventory, NativePolicySource, clip,
};
use palisade_proto::events::{BoundedVec, Guid, Timestamp};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

type Listing = BTreeMap<Guid, Option<String>>;
pub(super) fn guid(value: &str) -> io::Result<Guid> {
    value
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(value)
        .to_ascii_lowercase()
        .parse()
        .map_err(io::Error::other)
}
const TOOL_LIMIT: usize = 1 << 20;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ToolListing {
    policies: Vec<ToolPolicy>,
}
#[derive(Deserialize)]
struct ToolPolicy {
    #[serde(rename = "PolicyID")]
    id: String,
    #[serde(rename = "IsEnforced")]
    active: bool,
    #[serde(rename = "FriendlyName")]
    name: Option<String>,
}
fn active_list(raw: &[u8]) -> io::Result<Listing> {
    if raw.len() > TOOL_LIMIT {
        return Err(io::Error::other("native policy list exceeds size limit"));
    }
    let decoded;
    let text = if raw.starts_with(&[0xff, 0xfe]) || raw.starts_with(b"{\0") {
        let raw = raw.strip_prefix(&[0xff, 0xfe]).unwrap_or(raw);
        let (pairs, tail) = raw.as_chunks::<2>();
        if !tail.is_empty() {
            return Err(io::Error::other("incomplete policy list encoding"));
        }
        let words = pairs
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect::<Vec<_>>();
        decoded = String::from_utf16(&words).map_err(io::Error::other)?;
        decoded.as_bytes()
    } else {
        raw.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(raw)
    };
    let list: ToolListing = serde_json::from_slice(text).map_err(io::Error::other)?;
    if list.policies.len() > MAX_POLICIES {
        return Err(io::Error::other("excess native policy list entries"));
    }
    let mut policies = Listing::new();
    let mut seen = std::collections::BTreeSet::new();
    for p in list.policies {
        let id = guid(&p.id)?;
        if !seen.insert(id) {
            return Err(io::Error::other("duplicate GUID in native policy list"));
        }
        if p.active {
            policies.insert(id, p.name);
        }
    }
    Ok(policies)
}
fn installed(dir: &Path) -> io::Result<Listing> {
    let mut list = Listing::new();
    for (i, entry) in std::fs::read_dir(dir)?.enumerate() {
        if i >= 1024 {
            return Err(io::Error::other("excess native policy directory entries"));
        }
        let entry = entry?;
        let path = entry.path();
        if !path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("cip"))
        {
            continue;
        }
        if !entry.file_type()?.is_file() {
            return Err(io::Error::other("unexpected native policy directory entry"));
        }
        let name = path
            .file_stem()
            .and_then(|n| n.to_str())
            .ok_or_else(|| io::Error::other("invalid policy filename"))?;
        let id = guid(name)?;
        if list.insert(id, None).is_some() {
            return Err(io::Error::other("duplicate policy filename GUID"));
        }
    }
    Ok(list)
}

fn snapshot(
    checked_at: Timestamp,
    source: NativePolicySource,
    list: Listing,
    activations: &BTreeMap<Guid, NativeActivation>,
    detail: Option<String>,
) -> NativePolicyInventory {
    let omitted = u32::try_from(list.len().saturating_sub(64)).unwrap_or(u32::MAX);
    let policies = list
        .into_iter()
        .take(64)
        .map(|(id, name)| NativePolicy {
            id,
            name: name.as_deref().and_then(clip),
            last_activation: activations.get(&id).cloned(),
        })
        .collect();
    NativePolicyInventory {
        checked_at,
        source,
        policies: BoundedVec::new(policies).unwrap_or_default(),
        omitted,
        detail: detail.as_deref().and_then(clip),
    }
}

#[cfg(windows)]
pub(crate) mod windows {
    use super::*;
    use crate::comms::events::LiveEventUploader;
    use crate::eventlog::journal::Journal;
    use crate::pipeline::{core::EventOwner, upload::Uploader};
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::sync::{Arc, Mutex, PoisonError};
    use tokio::io::AsyncReadExt;

    /// A periodic point-in-time observation shared by health and check-in.
    pub(crate) struct Probe {
        db: PathBuf,
        client: LiveEventUploader,
        last: Mutex<Option<(EventOwner, NativePolicyInventory)>>,
    }
    impl Probe {
        pub(crate) fn new(db: PathBuf, client: LiveEventUploader) -> Self {
            Self {
                db,
                client,
                last: Mutex::default(),
            }
        }
        fn owner(&self) -> EventOwner {
            self.client.event_owner().unwrap_or(EventOwner::UNENROLLED)
        }
        pub(crate) fn current(&self) -> Option<NativePolicyInventory> {
            let owner = self.owner();
            self.last
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .filter(|(bound, _)| *bound == owner)
                .map(|(_, v)| v.clone())
        }
        pub(crate) async fn refresh(&self, now: Timestamp) {
            let owner = self.owner();
            let result = self.read(owner, now).await;
            let value = result.unwrap_or_else(|e| {
                snapshot(
                    now,
                    NativePolicySource::Unavailable,
                    Listing::new(),
                    &BTreeMap::new(),
                    Some(e.to_string()),
                )
            });
            if owner == self.owner() {
                *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some((owner, value));
            }
        }
        async fn read(
            &self,
            owner: EventOwner,
            now: Timestamp,
        ) -> io::Result<NativePolicyInventory> {
            let system = crate::ffi::eventlog::system_directory()?;
            let tool = system.join(super::super::os_ids::POLICY_LIST_EXECUTABLE);
            let listing = tokio::time::timeout(std::time::Duration::from_secs(5), query(tool))
                .await
                .map_err(|_| io::Error::other("native policy list timed out"))
                .and_then(|v| v);
            let db = self.db.clone();
            tokio::task::spawn_blocking(move || {
                let (source, list, mut detail) = match listing {
                    Ok(items) => (NativePolicySource::ActivePolicyList, items, None),
                    Err(tool_error) => {
                        let files = installed(
                            &system
                                .join("CodeIntegrity")
                                .join("CiPolicies")
                                .join("Active"),
                        )
                        .map_err(|dir_error| {
                            io::Error::other(format!(
                                "policy list: {tool_error}; active directory: {dir_error}"
                            ))
                        })?;
                        (
                            NativePolicySource::ActiveDirectory,
                            files,
                            Some(format!(
                                "policy list: {tool_error}; membership is based on filenames"
                            )),
                        )
                    }
                };
                let activations = (|| {
                    if !db.try_exists()? {
                        return Ok(BTreeMap::new());
                    }
                    Journal::open(&db, Arc::from(crate::policy_cache::protect::platform()))?
                        .activations(owner)
                })()
                .unwrap_or_else(|e| {
                    let text = format!("activation journal: {e}");
                    match detail.as_mut() {
                        Some(why) => {
                            why.push_str("; ");
                            why.push_str(&text);
                        }
                        None => detail = Some(text),
                    }
                    BTreeMap::new()
                });
                Ok(snapshot(now, source, list, &activations, detail))
            })
            .await
            .map_err(io::Error::other)?
        }
    }
    async fn query(tool: PathBuf) -> io::Result<Listing> {
        let mut child = tokio::process::Command::new(tool)
            .args(["-lp", "-json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing policy list output"))?;
        let mut bytes = Vec::new();
        stdout
            .take((TOOL_LIMIT + 1) as u64)
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() > TOOL_LIMIT {
            return Err(io::Error::other("native policy list exceeds size limit"));
        }
        let status = child.wait().await?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "native policy tool exited {status}"
            )));
        }
        active_list(&bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "a244370e-44c9-4c06-b551-f6016e563076";
    #[test]
    fn current_membership_and_historical_evidence_remain_distinct() {
        let b = "a244370e-44c9-4c06-b551-f6016e563077";
        let input = format!(
            r#"{{"Policies":[{{"PolicyID":"{{{ID}}}","FriendlyName":"Audit policy","IsEnforced":true}},{{"PolicyID":"{b}","IsEnforced":false}}]}}"#
        );
        let time = Timestamp::from_unix_micros(500).unwrap();
        let activated = NativeActivation {
            observed_at: time,
            options: Some(1 << 16),
            sha256: None,
        };
        let prior = BTreeMap::from([
            (guid(ID).unwrap(), activated.clone()),
            (guid(b).unwrap(), activated.clone()),
        ]);
        let list = active_list(input.as_bytes()).unwrap();
        assert_eq!(
            active_list(input.replace(ID, &ID.to_ascii_uppercase()).as_bytes()).unwrap(),
            list
        );
        let utf16: Vec<_> = input.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(active_list(&utf16).unwrap(), list);
        let result = snapshot(
            time,
            NativePolicySource::ActivePolicyList,
            list,
            &prior,
            None,
        );
        assert_eq!(result.policies.len(), 1);
        assert_eq!(
            result
                .policies
                .iter()
                .next()
                .unwrap()
                .last_activation
                .as_ref(),
            Some(&activated)
        );
        for bad in [
            "{}",
            r#"{"Policies":null}"#,
            &input.replace("true", "null"),
            &input.replace(b, ID),
        ] {
            assert!(active_list(bad.as_bytes()).is_err());
        }
    }
    #[test]
    fn directory_observation_checks_guid_names_without_claiming_activation() {
        let dir = std::env::temp_dir().join(format!("palisade-policy-list-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join(format!("{{{ID}}}.cip")), []).unwrap();
        std::fs::write(dir.join("other.txt"), []).unwrap();
        let list = installed(&dir).unwrap();
        assert_eq!(
            list.keys().copied().collect::<Vec<_>>(),
            [guid(ID).unwrap()]
        );
        std::fs::write(dir.join("invalid.cip"), []).unwrap();
        assert!(installed(&dir).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
