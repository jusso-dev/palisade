//! Additional approval for #67 mutations after the pipe has authenticated the caller.

use palisade_proto::{
    events::{HostId, TenantId, Timestamp, Uuid7},
    local::{AccessTier, CallerIdentity, Outcome, Request, UnlockOperation},
    pki::{
        daily_code::{DailyCode, DeviceSecret},
        unlock::{Operation, UnlockToken},
    },
    policy_bundle::select::Load,
};

use crate::{
    policy_cache::Active,
    tamper::{
        Guard,
        redeem::{BreakGlassCredential, BreakGlassPolicy, Device},
    },
};

/// Only the current signed policy may enable a local credential. Signed unlock
/// tokens have their own enrollment trust and do not require a policy bundle.
pub(crate) fn local_policy(
    active: &Active,
    tenant: TenantId,
    device: HostId,
    group: Uuid7,
    now: Timestamp,
) -> BreakGlassPolicy {
    use palisade_policy::bundle::TargetScope;
    if matches!(active.load(), Load::Active { signed: true, .. })
        && active.header().is_some_and(|h| {
            h.target.tenant == tenant.0
                && match h.target.scope {
                    TargetScope::Device(id) => id == device.0,
                    TargetScope::Group(id) => id == group,
                }
                && h.expires_at.is_none_or(|end| now.unix_micros() < end)
        })
    {
        BreakGlassPolicy::from_policy_settings(&active.policy().policy().document().policy.settings)
    } else {
        BreakGlassPolicy::default()
    }
}

pub(crate) fn authorize(
    request: &Request,
    caller: CallerIdentity,
    code: &str,
    guard: Option<&Guard>,
    enrollment: impl FnOnce(Timestamp) -> Option<(Device, Option<DeviceSecret>, BreakGlassPolicy)>,
) -> Result<(), Outcome> {
    let op = match request {
        Request::LogLevel { .. } | Request::DiagCollect { .. } => Operation::Diagnostics,
        Request::ServiceRestart { .. } => Operation::Stop,
        Request::CheckIn { .. }
        | Request::InventoryRescan { .. }
        | Request::CacheFlush { .. }
        | Request::GroupsRefresh { .. }
        | Request::PolicyRollback { .. } => Operation::Maintenance,
        _ => return Err(Outcome::Denied),
    };
    match caller.tier {
        AccessTier::System => return Ok(()),
        AccessTier::Interactive => return Err(Outcome::Denied),
        AccessTier::Admin => {}
    }
    let guard = guard.filter(|g| g.started()).ok_or(Outcome::Denied)?;
    if !code.is_empty() {
        let (device, secret, policy) = enrollment(
            Timestamp::from_unix_micros(guard.credential_time_micros()).ok_or(Outcome::Denied)?,
        )
        .ok_or(Outcome::Denied)?;
        let credential = if UnlockToken::from_text(code).is_ok() {
            BreakGlassCredential::UnlockToken(code)
        } else if policy.daily_code_enabled && DailyCode::parse(code).is_ok() {
            BreakGlassCredential::DailyCode(code)
        } else {
            BreakGlassCredential::CliPassword(code)
        };
        guard
            .redeem_credential(credential, &device, secret.as_ref(), &policy, op)
            .map_err(|_| Outcome::Denied)?;
    }
    guard.authorize(op).map_err(|_| Outcome::Denied)
}

/// Redeems a break-glass credential submitted through `Request::Unlock` over
/// local IPC (#222), mapping `UnlockOperation` onto [`Operation`] and routing
/// to [`Guard::redeem_credential`].
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn redeem_ipc_unlock(
    operation: UnlockOperation,
    token: &str,
    guard: Option<&Guard>,
    enrollment: impl FnOnce(Timestamp) -> Option<(Device, Option<DeviceSecret>, BreakGlassPolicy)>,
) -> Result<String, Outcome> {
    let op = match operation {
        UnlockOperation::Stop => Operation::Stop,
        UnlockOperation::Uninstall => Operation::Uninstall,
    };
    let guard = guard.filter(|g| g.started()).ok_or(Outcome::Unavailable)?;
    if token.is_empty() {
        return Err(Outcome::Denied);
    }
    let now =
        Timestamp::from_unix_micros(guard.credential_time_micros()).ok_or(Outcome::Unavailable)?;
    let (device, secret, policy) = enrollment(now).ok_or(Outcome::Unavailable)?;
    let credential = if UnlockToken::from_text(token).is_ok() {
        BreakGlassCredential::UnlockToken(token)
    } else if policy.stopcode_enabled
        && policy
            .stopcode_hash
            .as_ref()
            .is_some_and(|h| h.verify(token))
    {
        BreakGlassCredential::GroupStopCode(token)
    } else if policy
        .cli_password_hash
        .as_ref()
        .is_some_and(|h| h.verify(token))
    {
        BreakGlassCredential::CliPassword(token)
    } else if policy.daily_code_enabled && secret.is_some() && DailyCode::parse(token).is_ok() {
        BreakGlassCredential::DailyCode(token)
    } else if policy.stopcode_enabled {
        BreakGlassCredential::GroupStopCode(token)
    } else if policy.cli_password_hash.is_some() {
        BreakGlassCredential::CliPassword(token)
    } else {
        BreakGlassCredential::DailyCode(token)
    };
    guard
        .redeem_credential(credential, &device, secret.as_ref(), &policy, op)
        .map_err(|_| Outcome::Denied)?;
    if !guard.allows(op) {
        return Err(Outcome::Unavailable);
    }
    Ok(format!("unlocked {}", op.label()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_cache::protect::MemoryProtector;
    use crate::tamper::events::BoundedTamperSink;
    use crate::tamper::state::StateStore;
    use palisade_core::platform::{Clock, MonotonicTime, UtcTime};
    use palisade_proto::pki::{
        KeyPurpose, KeyStatus, SignatureAlgorithm, Signer, SoftwareSigner, TrustSet, TrustedKey,
        Validity,
        secret_code::{Argon2Params, SecretCodeHash},
        unlock::{Claims, Operations},
    };
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    const FAST_ARGON2: Argon2Params = Argon2Params {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };
    const NOW: i64 = 1_760_000_000_000_000;
    const DAY: i64 = 86_400 * 1_000_000;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("pal-ipc-mut-{tag}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Debug)]
    struct FixedClock(i64);

    impl Clock for FixedClock {
        fn now_utc(&self) -> UtcTime {
            UtcTime(self.0)
        }
        fn monotonic(&self) -> MonotonicTime {
            MonotonicTime(1_000)
        }
    }

    fn test_ids() -> (TenantId, HostId) {
        (
            TenantId("019a0000-0000-7000-8000-000000000001".parse().unwrap()),
            HostId("019a0000-0000-7000-8000-000000000002".parse().unwrap()),
        )
    }

    fn setup_guard_and_signer() -> (
        TempDir,
        Guard,
        SoftwareSigner,
        palisade_proto::pki::Kid,
        Device,
    ) {
        let dir = TempDir::new("ipc-unlock");
        let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FixedClock(NOW));
        let store =
            StateStore::in_dir(dir.path(), Box::new(MemoryProtector::new().unwrap())).unwrap();
        let events = Arc::new(BoundedTamperSink::default());
        let guard = Guard::new(store, clock, events, NOW - DAY);
        guard.start().unwrap();
        let (tenant, device_id) = test_ids();
        let mut signer = SoftwareSigner::new();
        let p384 = SignatureAlgorithm::EcdsaP384Sha384;
        let ed = SignatureAlgorithm::Ed25519;
        let root_kid = signer.generate(KeyPurpose::RootCa, p384).unwrap();
        let unlock_kid = signer.generate(KeyPurpose::UnlockToken, ed).unwrap();
        let valid_from = Timestamp::from_unix_micros(NOW - DAY).unwrap();
        let valid_until = Timestamp::from_unix_micros(NOW + 365 * DAY).unwrap();
        let validity = Validity::new(valid_from, valid_until).unwrap();
        let mut trust = TrustSet::new(1, valid_from, &[p384, ed]).unwrap();
        trust
            .add_trust_key(
                TrustedKey::new(
                    signer.public_key(&root_kid).unwrap(),
                    signer.purpose(&root_kid).unwrap(),
                    p384,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();
        trust
            .add_unlock_key(
                TrustedKey::new(
                    signer.public_key(&unlock_kid).unwrap(),
                    signer.purpose(&unlock_kid).unwrap(),
                    ed,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();
        let device = Device {
            device: device_id,
            tenant,
            trust,
        };
        (dir, guard, signer, unlock_kid, device)
    }

    #[test]
    fn ipc_unlock_redeems_signed_token_and_rejects_replay_and_wrong_device() {
        let (_dir, guard, signer, unlock_kid, device) = setup_guard_and_signer();
        let now = Timestamp::from_unix_micros(NOW).unwrap();
        let expires = Timestamp::from_unix_micros(NOW + 3_600_000_000).unwrap();
        let issuer: Uuid7 = "019a0000-0000-7000-8000-000000000009".parse().unwrap();

        let token = UnlockToken::sign(
            Claims {
                kid: unlock_kid,
                device: device.device,
                tenant: device.tenant,
                ops: Operations::new(&[Operation::Stop]).unwrap(),
                not_before: now,
                expires,
                nonce: [0x11; 16],
                issuer,
                reason: "maintenance".into(),
                ticket: None,
                single_use: true,
            },
            &signer,
        )
        .unwrap()
        .to_text();

        assert_eq!(
            redeem_ipc_unlock(UnlockOperation::Stop, &token, None, |_| None),
            Err(Outcome::Unavailable)
        );

        let ok = redeem_ipc_unlock(UnlockOperation::Stop, &token, Some(&guard), |_| {
            Some((device.clone(), None, BreakGlassPolicy::default()))
        })
        .unwrap();
        assert_eq!(ok, "unlocked stop");
        assert!(guard.allows(Operation::Stop));

        assert_eq!(
            redeem_ipc_unlock(UnlockOperation::Stop, &token, Some(&guard), |_| {
                Some((device.clone(), None, BreakGlassPolicy::default()))
            }),
            Err(Outcome::Denied)
        );

        let other_device = HostId("019a0000-0000-7000-8000-000000000099".parse().unwrap());
        let wrong_token = UnlockToken::sign(
            Claims {
                kid: unlock_kid,
                device: other_device,
                tenant: device.tenant,
                ops: Operations::new(&[Operation::Uninstall]).unwrap(),
                not_before: now,
                expires,
                nonce: [0x22; 16],
                issuer,
                reason: "other device".into(),
                ticket: None,
                single_use: true,
            },
            &signer,
        )
        .unwrap()
        .to_text();
        assert_eq!(
            redeem_ipc_unlock(
                UnlockOperation::Uninstall,
                &wrong_token,
                Some(&guard),
                |_| { Some((device.clone(), None, BreakGlassPolicy::default())) }
            ),
            Err(Outcome::Denied)
        );
    }

    #[test]
    fn ipc_unlock_supports_group_stop_code_and_daily_code() {
        let (_dir, guard, _signer, _unlock_kid, device) = setup_guard_and_signer();
        let stop_hash = SecretCodeHash::hash_argon2id("GroupStop#2026", FAST_ARGON2).unwrap();
        let policy = BreakGlassPolicy {
            stopcode_enabled: true,
            stopcode_hash: Some(stop_hash),
            daily_code_enabled: true,
            daily_code_tolerance_days: 1,
            ..BreakGlassPolicy::default()
        };
        let ok = redeem_ipc_unlock(
            UnlockOperation::Uninstall,
            "GroupStop#2026",
            Some(&guard),
            |_| Some((device.clone(), None, policy.clone())),
        )
        .unwrap();
        assert_eq!(ok, "unlocked uninstall");
        assert!(guard.allows(Operation::Uninstall));

        let secret = DeviceSecret::from_bytes([0x5A; 32]);
        let day = palisade_proto::pki::daily_code::UtcDay::from_timestamp(
            Timestamp::from_unix_micros(NOW).unwrap(),
        );
        let daily =
            DailyCode::derive(&secret, day, Operations::new(&[Operation::Stop]).unwrap()).to_text();
        let ok = redeem_ipc_unlock(UnlockOperation::Stop, &daily, Some(&guard), |_| {
            Some((device.clone(), Some(secret.clone()), policy.clone()))
        })
        .unwrap();
        assert_eq!(ok, "unlocked stop");
    }

    #[test]
    fn ipc_unlock_disambiguates_numeric_stop_code_and_cli_password_when_all_enabled() {
        let (_dir, guard, _signer, _unlock_kid, device) = setup_guard_and_signer();
        // A numeric stop code matching DailyCode::parse syntax must still unlock
        // via GroupStopCode even when daily codes are enabled without a secret.
        let stop_hash = SecretCodeHash::hash_argon2id("12345 - 67890", FAST_ARGON2).unwrap();
        let cli_hash = SecretCodeHash::hash_argon2id("CliBreakGlass!99", FAST_ARGON2).unwrap();
        let policy = BreakGlassPolicy {
            stopcode_enabled: true,
            stopcode_hash: Some(stop_hash),
            daily_code_enabled: true,
            daily_code_tolerance_days: 1,
            cli_password_hash: Some(cli_hash),
            ..BreakGlassPolicy::default()
        };
        let ok = redeem_ipc_unlock(
            UnlockOperation::Uninstall,
            "12345 - 67890",
            Some(&guard),
            |_| Some((device.clone(), None, policy.clone())),
        )
        .unwrap();
        assert_eq!(ok, "unlocked uninstall");
        assert!(guard.allows(Operation::Uninstall));

        // A valid CLI password must unlock Stop even when stop codes are also enabled.
        let ok = redeem_ipc_unlock(
            UnlockOperation::Stop,
            "CliBreakGlass!99",
            Some(&guard),
            |_| Some((device.clone(), None, policy.clone())),
        )
        .unwrap();
        assert_eq!(ok, "unlocked stop");
        assert!(guard.allows(Operation::Stop));
    }
}
