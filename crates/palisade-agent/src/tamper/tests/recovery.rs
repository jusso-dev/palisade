use super::*;
use crate::tamper::state::RecoveryRedemption::{Redeemed, Retry};
use crate::update::snapshot::RollbackCache;
use palisade_proto::{
    events::Sha256Hex,
    pki::unlock::recovery::{self, RecoveryRelease, RecoveryScope},
    policy_bundle::at_rest::KeyRing,
    update::{Arch, Sha512Hex},
};
use std::{
    fs, io,
    io::Write as _,
    process::{Command, Stdio},
    sync::Barrier,
};

fn scope() -> RecoveryScope {
    RecoveryScope {
        transaction: uuid(4),
        arch: Arch::X86_64,
        source: RecoveryRelease {
            version: "1.1.0".parse().unwrap(),
            sha256: Sha256Hex::from_bytes([1; 32]),
            sha512: Sha512Hex::from_bytes([2; 64]),
        },
        destination: RecoveryRelease {
            version: "1.0.0".parse().unwrap(),
            sha256: Sha256Hex::from_bytes([3; 32]),
            sha512: Sha512Hex::from_bytes([4; 64]),
        },
    }
}

fn approval(pki: &Pki, scope: &RecoveryScope, nonce: u8) -> String {
    approval_at(pki, scope, nonce, NOW)
}

fn approval_at(pki: &Pki, scope: &RecoveryScope, nonce: u8, at: i64) -> String {
    recovery::sign(
        &Claims {
            kid: pki.unlock,
            tenant: pki.device.tenant,
            device: pki.device.device,
            ops: Operations::DOWNGRADE,
            not_before: ts(at - MINUTE),
            expires: ts(at + HOUR),
            nonce: [nonce; 16],
            issuer: uuid(3),
            reason: "rollback".to_owned(),
            ticket: None,
            single_use: true,
        },
        scope,
        &pki.signer,
    )
    .unwrap()
}

fn redeem(
    rig: &Rig,
    text: &str,
    expected: &RecoveryScope,
) -> io::Result<state::RecoveryRedemption> {
    rig.store()
        .redeem_recovery(text, expected, &*rig.clock, |_| Ok(rig.pki.device.clone()))
}

#[test]
fn recovery_checks_signed_scope_and_rejects_conflicting_valid_grants() {
    let rig = Rig::new("recovery-scope");
    let expected = scope();
    let text = approval(&rig.pki, &expected, 1);
    let other_tx = RecoveryScope {
        transaction: uuid(5),
        ..expected
    };
    let other_msi = RecoveryScope {
        destination: RecoveryRelease {
            sha512: Sha512Hex::from_bytes([9; 64]),
            ..expected.destination
        },
        ..expected
    };
    assert!(redeem(&rig, &text, &other_tx).is_err());
    let untrusted = pki();
    assert!(redeem(&rig, &approval(&untrusted, &expected, 1), &expected).is_err());
    for device in [
        Device {
            tenant: TenantId(uuid(9)),
            ..rig.pki.device.clone()
        },
        Device {
            device: HostId(uuid(9)),
            ..rig.pki.device.clone()
        },
    ] {
        assert!(
            rig.store()
                .redeem_recovery(&text, &expected, &*rig.clock, |_| Ok(device))
                .is_err()
        );
    }
    assert_eq!(redeem(&rig, &text, &expected).unwrap(), Redeemed);
    for changed in [other_tx, other_msi] {
        assert!(redeem(&rig, &text, &changed).is_err());
        // Even another valid approval reusing this nonce cannot change ownership.
        assert!(redeem(&rig, &approval(&rig.pki, &changed, 1), &changed).is_err());
    }
    assert_eq!(redeem(&rig, &text, &expected).unwrap(), Retry);
    assert!(rig.store().load().unwrap().session.is_none());
    let legacy = rig.pki.token(&[Operation::Downgrade], 2, HOUR);
    assert!(redeem(&rig, &legacy, &expected).is_err());
    assert!(rig.unlock(&legacy, Operation::Downgrade).is_ok());
    assert!(redeem(&rig, &approval(&rig.pki, &expected, 2), &expected).is_err());
}

#[test]
fn recovery_rechecks_wall_clock_and_persisted_floor() {
    let rig = Rig::new("recovery-expiry");
    let expected = scope();
    let text = approval(&rig.pki, &expected, 1);
    rig.clock.set_utc(NOW - 2 * MINUTE);
    assert!(redeem(&rig, &text, &expected).is_err());
    rig.clock.set_utc(NOW);
    assert_eq!(redeem(&rig, &text, &expected).unwrap(), Redeemed);
    rig.clock.set_utc(NOW + HOUR);
    assert!(redeem(&rig, &text, &expected).is_err());
    rig.guard().anchor(NOW + HOUR).unwrap();
    rig.clock.set_utc(NOW);
    assert!(redeem(&rig, &text, &expected).is_err());
}

#[test]
fn recovery_revocations_survive_ack_restart_and_snapshot_restore() {
    for captured in [true, false] {
        let rig = Rig::new("recovery-revoked");
        let expected = scope();
        let cache = RollbackCache::new(&rig.dir);
        if captured {
            rig.guard();
        }
        cache
            .take_snapshot(expected.destination.version, ts(NOW))
            .unwrap();
        let text = approval(&rig.pki, &expected, 1);
        assert_eq!(redeem(&rig, &text, &expected).unwrap(), Redeemed);
        let live = approval(&rig.pki, &expected, 3);
        assert_eq!(redeem(&rig, &live, &expected).unwrap(), Redeemed);
        let guard = rig.guard();
        let nonces = [[1; 16], [2; 16]];
        guard.revoke_nonces(&nonces, NOW + DAY).unwrap();
        guard.ack_revocations(&nonces).unwrap();
        drop(guard);
        cache.restore_snapshot().unwrap();
        rig.guard();
        assert_eq!(redeem(&rig, &live, &expected).unwrap(), Retry);
        for nonce in [1, 2] {
            assert!(redeem(&rig, &approval(&rig.pki, &expected, nonce), &expected).is_err());
        }
    }
}

#[test]
fn recovery_keeps_live_receipts_until_the_persisted_floor_permits_pruning() {
    let rig = Rig::new("recovery-capacity");
    let expected = scope();
    for nonce in 0..64 {
        let text = approval(&rig.pki, &expected, nonce);
        assert_eq!(redeem(&rig, &text, &expected).unwrap(), Redeemed);
    }
    let next = approval_at(&rig.pki, &expected, 64, NOW + HOUR);
    rig.clock.set_utc(NOW + HOUR);
    assert!(redeem(&rig, &next, &expected).is_err());
    rig.clock.set_utc(NOW);
    let original = approval(&rig.pki, &expected, 0);
    assert_eq!(redeem(&rig, &original, &expected).unwrap(), Retry);
    rig.guard().anchor(NOW + HOUR).unwrap();
    assert_eq!(redeem(&rig, &next, &expected).unwrap(), Redeemed);
    assert!(redeem(&rig, &original, &expected).is_err());
}

#[test]
fn recovery_failed_write_cannot_authorize_or_erase_previous_receipts() {
    let rig = Rig::new("recovery-write-failure");
    let expected = scope();
    let first = approval(&rig.pki, &expected, 1);
    let second = approval(&rig.pki, &expected, 2);
    assert_eq!(redeem(&rig, &first, &expected).unwrap(), Redeemed);
    // Block the atomic writer's temporary file. The old sealed file stays readable.
    let tmp = rig.dir.join("recovery-redemptions.sealed.tmp");
    fs::create_dir(&tmp).unwrap();
    assert!(redeem(&rig, &second, &expected).is_err());
    fs::remove_dir(tmp).unwrap();
    assert_eq!(redeem(&rig, &first, &expected).unwrap(), Retry);
    assert_eq!(redeem(&rig, &second, &expected).unwrap(), Redeemed);
    fs::write(rig.dir.join("recovery-redemptions.sealed"), b"damaged").unwrap();
    assert!(redeem(&rig, &second, &expected).is_err());
}

#[test]
fn recovery_concurrent_redemption_has_one_durable_winner() {
    let rig = Rig::new("recovery-concurrent");
    let scopes = [
        scope(),
        RecoveryScope {
            transaction: uuid(5),
            ..scope()
        },
    ];
    let tokens = scopes.map(|s| approval(&rig.pki, &s, 1));
    let barrier = Barrier::new(4);
    std::thread::scope(|threads| {
        let mut attempts = Vec::new();
        for i in [0, 1, 0, 1] {
            let (rig, text, expected, barrier) = (&rig, &tokens[i], &scopes[i], &barrier);
            attempts.push(threads.spawn(move || {
                barrier.wait();
                redeem(rig, text, expected)
            }));
        }
        let outcomes: Vec<_> = attempts
            .into_iter()
            .map(|t| t.join().unwrap().ok())
            .collect();
        assert_eq!(outcomes.iter().filter(|r| **r == Some(Redeemed)).count(), 1);
        assert_eq!(outcomes.iter().filter(|r| **r == Some(Retry)).count(), 1);
        assert_eq!(outcomes[0].is_some(), outcomes[2].is_some());
        assert_ne!(outcomes[0].is_some(), outcomes[1].is_some());
    });
}

#[test]
fn recovery_retries_from_a_new_process() {
    // The new process receives only disposable verification material and a
    // test machine key over stdin. Its retry reads the sealed receipt on disk.
    const CHILD_DIR: &str = "PALISADE_TEST_RECOVERY_RESTART_DIR";
    if let Some(dir) = std::env::var_os(CHILD_DIR) {
        let (ring, trust, token): (Vec<u8>, Vec<u8>, String) =
            serde_json::from_reader(io::stdin().lock()).unwrap();
        let protector = MemoryProtector::from_test_keyring(KeyRing::decode(&ring).unwrap());
        let store = StateStore::in_dir(Path::new(&dir), Box::new(protector)).unwrap();
        let device = Device {
            device: HostId(uuid(1)),
            tenant: TenantId(uuid(2)),
            trust: TrustSet::decode(&trust).unwrap(),
        };
        assert_eq!(
            store
                .redeem_recovery(&token, &scope(), &*TestClock::at(NOW), |_| Ok(device))
                .unwrap(),
            Retry
        );
        return;
    }
    let ring = KeyRing::generate().unwrap();
    let key = ring.encode();
    let pki = pki();
    let dir = TempDir::new("recovery-process");
    let token = approval(&pki, &scope(), 1);
    let store = StateStore::in_dir(
        dir.path(),
        Box::new(MemoryProtector::from_test_keyring(ring)),
    )
    .unwrap();
    assert_eq!(
        store
            .redeem_recovery(&token, &scope(), &*TestClock::at(NOW), |_| Ok(pki
                .device
                .clone()))
            .unwrap(),
        Redeemed
    );
    drop(store);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            concat!(module_path!(), "::recovery_retries_from_a_new_process")
                .split_once("::")
                .unwrap()
                .1,
        ])
        .env(CHILD_DIR, dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&(key, pki.device.trust.encode().unwrap(), token)).unwrap())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
}
