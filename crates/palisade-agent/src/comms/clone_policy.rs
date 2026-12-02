//! Seed a newly issued clone's private cache once, during its first enrolment.
//! Image markers locate candidate bytes. Only the pinned reply and policy signer
//! can authorise them. Restarts never repeat the seed or replace a rollback floor.

use super::{
    CommsConfig, Identity, IdentityStore, StartError, anchor_of, checkin, enrolled_client,
};
use crate::policy_cache::{
    BoundedSink, CacheSetup, EnvelopeVerifier, PolicyCache, PolicyOwner, SignedEnvelopes, store,
};
use arc_swap::ArcSwap;
use palisade_proto::{
    comms::PATH_POLICY,
    events::{HostId, Timestamp},
    policy_bundle::{BundleMeta, EffectiveMode, Examined},
};
use std::{fs, sync::Arc};

/// Reserve an unused namespace. An existing path can never be reinitialised.
pub(super) fn reserve(
    data: &std::path::Path,
    device: HostId,
    protector: &dyn crate::policy_cache::Protector,
) -> std::io::Result<()> {
    fs::create_dir_all(data.join("policy/devices"))?;
    let dir = super::identity::clone_cache_dir(data, device);
    fs::create_dir(&dir)?;
    crate::tamper::keys::record_key(&dir, protector)?;
    Ok(())
}

pub(super) async fn seed(
    config: &CommsConfig,
    identity: &Identity,
    template: HostId,
    credential: &IdentityStore,
    now: Timestamp,
) -> Result<(), StartError> {
    let data = &config.data_dir;
    let Some(head) = identity
        .clone_policy
        .and_then(|policy| policy.head)
        .filter(|h| h.version > 0)
    else {
        return Ok(());
    };
    let trust = Arc::new(ArcSwap::from_pointee(anchor_of(identity, now)?.1));
    let verifier = SignedEnvelopes::new(trust.clone());
    let owner = PolicyOwner::from(identity);
    let expected = BundleMeta {
        target: owner.target,
        version: head.version,
        sha256: head.bundle_hash,
    };
    let matches = |bytes: &[u8]| {
        let checked = verifier.examine(bytes, now, EffectiveMode::ENFORCE);
        matches!(checked.examined, Examined::Parsed {
            meta, signature_valid: true, schema_supported: true, agent_supported: true
        } if meta == expected)
            && checked.decoded.is_some_and(|bundle| {
                bundle
                    .header
                    .expires_at
                    .is_none_or(|end| end > now.unix_micros())
            })
    };
    let source = super::identity::clone_cache_dir(data, template);
    let source = if source.is_dir() { &source } else { data };
    let local = store::read_limited(&source.join("policy/active"), store::MAX_FILE_BYTES);
    let envelope = if let Some(bytes) = local.ok().flatten().filter(|bytes| matches(bytes)) {
        bytes
    } else {
        // Encrypted images cannot yield plaintext under this device's protector.
        // The authenticated policy endpoint selects the group from this new leaf.
        let (client, _) = enrolled_client(identity, config, trust.clone())?;
        match client
            .request("GET", PATH_POLICY, None, checkin::MAX_POLICY_BYTES)
            .await
        {
            Ok(r) if r.status == 200 && matches(&r.body) => r.body,
            _ => {
                tracing::warn!("enrolment policy unavailable or superseded; waiting for check-in");
                return Ok(());
            }
        }
    };
    // Encrypt even before the service has loaded its install-time settings.
    // No template secret or rollback record enters the clone's store.
    let setup = CacheSetup::installed(
        data,
        owner,
        trust,
        Default::default(),
        true,
        Arc::new(BoundedSink::default()),
        &|| Ok(Box::new(credential.protector.clone())),
    )
    .map_err(StartError::Identity)?;
    let cache = PolicyCache::new(setup);
    cache.load_startup(now);
    if let Err(error) = cache.activate(&envelope, now) {
        tracing::warn!(%error, "could not activate the enrolment policy; waiting for check-in");
    }
    Ok(())
}
