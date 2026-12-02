//! Signed policy delivery, stock repository identification and authenticated upload.
use super::*;
use crate::inventory::{
    entry::{Discovery, EntryKey, IdentitySummary, InvEntry},
    files::InventoryFiles,
    store::{InventoryStore, MemoryStore},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use palisade_policy::model::file_signing::FileSigningSettings;
use palisade_proto::comms::repo::{Command, Trigger, content_sha256};

#[path = "../../../../palisade-fileid/tests/common/mod.rs"]
mod pe;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../palisade-fileid/tests/fixtures/timestamp")
            .join(name),
    )
    .unwrap()
}

fn timestamped_pe() -> Vec<u8> {
    let cms = fixture("leaf-rfc3161.p7");
    let length = cms.len() + 8;
    let mut entry = u32::try_from(length).unwrap().to_le_bytes().to_vec();
    entry.extend_from_slice(&[0, 2, 2, 0]);
    entry.extend(cms);
    entry.resize(length.next_multiple_of(8), 0);
    pe::PeBuilder {
        certificate: Some(entry),
        ..Default::default()
    }
    .build()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrolled_inventory_upload_uses_current_signed_file_trust() {
    let dir = data_dir("inventory-file-signing");
    std::fs::create_dir_all(&dir).unwrap();
    let bytes = timestamped_pe();
    let sha256 = content_sha256(&bytes);
    let path = dir.join("fixture.exe");
    std::fs::write(&path, &bytes).unwrap();
    let mut entry = InvEntry::new(
        EntryKey {
            volume_serial: 1,
            file_id: [1; 16],
        },
        path.to_str().unwrap().into(),
        palisade_core::platform::UtcTime(0),
        Discovery::InitialScan,
    );
    entry.stale = false;
    entry.identity = Some(IdentitySummary {
        sha256: Some(sha256.to_string()),
        size: Some(bytes.len() as u64),
        executable_content: Some(true),
        ..Default::default()
    });
    let mut store = MemoryStore::default();
    store.put(entry).unwrap();
    let files = InventoryFiles::new(Arc::new(Mutex::new(store)));
    let mut peer = InventoryPeer::new(&dir, files.clone()).await;
    let cache = cache(&dir, peer.ctx.trust.clone());
    peer.ctx
        .repo
        .as_mut()
        .unwrap()
        .set_files(Box::new(files.with_policy_cache(Some(cache.clone()))));
    peer.ctx.cache = Some(cache.clone());
    peer.ctx.metered = || false;

    let mut settings = FileSigningSettings {
        code_roots: vec![STANDARD.encode(fixture("root.der"))],
        ..Default::default()
    };
    let code_only = settings.clone();
    settings
        .tsa_roots
        .push(STANDARD.encode(fixture("tsa-root.der")));
    settings
        .crls
        .push(STANDARD.encode(fixture("crl-forged.der")));
    let forged = settings.clone();
    settings.crls = vec![STANDARD.encode(fixture("crl-leaf-before.der"))];
    for (index, (inputs, trusted, timestamp, issue)) in [
        (Some(settings), true, true, Some("revoked_chain")),
        (Some(forged.clone()), true, true, None),
        (Some(forged), true, true, None),
        (Some(code_only), true, false, Some("expired_leaf")),
        (None, false, false, None),
    ]
    .into_iter()
    .enumerate()
    {
        let version = index as u64 + 1;
        let (hash, envelope) = policy_envelope_for(
            &peer.env.server.pki,
            version,
            palisade_policy::bundle::TargetScope::Device(uuid(DEVICE)),
            |doc| doc.policy.settings.file_signing = inputs,
        );
        {
            let mut state = peer.env.server.state.lock().unwrap();
            state.trust_version = 2;
            state.policy = Some((version, hash, envelope));
            state.fail_identity_upload = index == 2;
            if index > 0 && index != 3 {
                state.commands = vec![Command::RequestIdentity {
                    id: uuid(&format!("019a0000-0000-7000-8000-{version:012x}")),
                    sha256,
                    recompute: true,
                }];
            }
        }
        assert!(matches!(
            peer.ctx.round(now()).await,
            Round::Ok {
                policy_updated: true,
                ..
            }
        ));
        assert_eq!(cache.current().policy_version(), version);
        let mut state = peer.env.server.state.lock().unwrap();
        if index == 2 {
            // The next policy must replace this prepared refresh on retry.
            assert!(state.repo_identities.is_empty());
            continue;
        }
        let [record] = std::mem::take(&mut state.repo_identities)
            .try_into()
            .unwrap();
        assert_eq!(record.sha256, sha256);
        assert_eq!(
            record.trigger,
            if index == 0 {
                Trigger::Inventory
            } else {
                Trigger::ServerRequest
            }
        );
        assert_eq!(record.refresh, index > 0);
        let content = record.content.as_map();
        let sig = &content["signatures"]["value"][0];
        assert_eq!(sig["trusted"], trusted);
        assert_eq!(
            sig["trusted_signing_time"].as_i64(),
            timestamp.then_some(1_609_459_200)
        );
        assert_eq!(
            content["signing_state"]["value"]["signer_issue"].as_str(),
            issue
        );
    }
    drop(peer);
    drop(cache);
    std::fs::remove_dir_all(dir).unwrap();
}
