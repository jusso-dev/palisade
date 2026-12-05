//! A device loses the final identity write after its predecessor was retired.

use super::*;
use palisade_proto::comms::{RenewRequest, RenewResponse};

pub(super) struct Receipt {
    predecessor: Vec<u8>,
    key: Sha256Hex,
    reply: RenewResponse,
}

impl Server {
    pub(super) fn renew(&self, body: &[u8], peer: Option<&[u8]>) -> (u16, &'static str, Vec<u8>) {
        let (_payload, key) = serde_json::from_slice::<RenewRequest>(body)
            .unwrap()
            .open()
            .unwrap();
        let peer = peer.unwrap();
        let key_hash = spki_sha256(key.spki_der());
        if !self.known(Some(peer)) {
            let s = self.state.lock().unwrap();
            return match &s.renewal {
                Some(receipt) if receipt.predecessor == peer && receipt.key == key_hash => (
                    200,
                    "application/json",
                    serde_json::to_vec(&receipt.reply).unwrap(),
                ),
                _ => problem(403, ErrorCode::DeviceRejected),
            };
        }
        let validity = self
            .state
            .lock()
            .unwrap()
            .renew_validities
            .pop_front()
            .unwrap_or_else(|| window(0, 30));
        let device = HostId(uuid(DEVICE));
        let cert = LeafCertificate::device(
            &self.pki.signer,
            &self.pki.issuing,
            &key,
            device,
            TenantId(uuid(TENANT)),
            validity,
        )
        .unwrap();
        let reply = RenewResponse {
            chain: BoundedVec::new(vec![
                Base64::new(cert.der().to_vec()).unwrap(),
                Base64::new(self.pki.issuing.der().to_vec()).unwrap(),
            ])
            .unwrap(),
            trust_set: None,
        };
        let bytes = serde_json::to_vec(&reply).unwrap();
        let mut s = self.state.lock().unwrap();
        s.renewals += 1;
        s.devices
            .insert(device, (cert.serial().to_vec(), key_hash, false));
        s.renewal = Some(Receipt {
            predecessor: peer.to_vec(),
            key: key_hash,
            reply,
        });
        (200, "application/json", bytes)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewal_recovers_from_failed_identity_write_after_restart_over_mtls() {
    let env = start("ABCDEFGHJKMN").await;
    let t = now().unix_micros();
    env.server.state.lock().unwrap().enrol_validity = Some(
        Validity::new(
            Timestamp::from_unix_micros(t - 420_000_000).unwrap(),
            Timestamp::from_unix_micros(t + 180_000_000).unwrap(),
        )
        .unwrap(),
    );
    let mut config = CommsConfig {
        data_dir: data_dir("renewal-crash"),
        enrol: Some(enrol_config(&env, env.server.code, env.server.pki.pin())),
        proxy: None,
        no_proxy: Vec::new(),
        ..CommsConfig::default()
    };
    let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
    let mut ctx = boot(&config, &machine).await;
    config.enrol = None;
    let old = ctx.current_leaf_der.clone();
    let tmp = config
        .data_dir
        .join(identity::IDENTITY_FILE)
        .with_extension("tmp");

    // A failed staging write must never reach the authority.
    std::fs::create_dir(&tmp).unwrap();
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    assert!(env.server.state.lock().unwrap().renewal.is_none());
    std::fs::remove_dir(&tmp).unwrap();

    let install = ctx.on_renewed.take().unwrap();
    let obstruct = tmp.clone();
    ctx.on_renewed = Some(Box::new(move |chain, key| {
        std::fs::create_dir(&obstruct)?;
        install(chain, key)
    }));
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    assert_eq!(ctx.current_leaf_der, old);
    assert_eq!(ctx.certificate_generation, 0);
    let issued = env
        .server
        .state
        .lock()
        .unwrap()
        .renewal
        .as_ref()
        .unwrap()
        .reply
        .chain
        .as_slice()[0]
        .as_bytes()
        .to_vec();
    drop(ctx);

    let mut recovering = boot(&config, &machine).await;
    assert_eq!(recovering.current_leaf_der, old);
    assert!(matches!(recovering.round(now()).await, Round::Retry { .. }));
    std::fs::remove_dir(&tmp).unwrap();
    drop(recovering);

    let mut restarted = boot(&config, &machine).await;
    assert!(matches!(restarted.round(now()).await, Round::Ok { .. }));
    assert_eq!(
        restarted.current_leaf_der.as_deref(),
        Some(issued.as_slice())
    );
    assert!(restarted.pending_key.is_none());
    drop(restarted);
    let mut installed = boot(&config, &machine).await;
    assert_eq!(
        installed.current_leaf_der.as_deref(),
        Some(issued.as_slice())
    );
    assert!(installed.pending_key.is_none());
    assert!(matches!(installed.round(now()).await, Round::Ok { .. }));
    assert_eq!(env.server.state.lock().unwrap().enrolments, 1);
    let stored = IdentityStore::new(&config.data_dir, Box::new(machine));
    assert_eq!(
        stored.load().unwrap().unwrap().enrolled_at_secs(),
        Some((t - 420_000_000).div_euclid(1_000_000))
    );
    std::fs::remove_dir_all(config.data_dir).unwrap();
}

/// Acceptance test (#224): continuous live mTLS check-ins across multiple
/// 10-minute certificate lifetimes renew automatically with zero dropped
/// requests, distinct rotated keys/certificates, and clean restart persistence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simulated_ten_minute_live_renewal_completes_with_zero_dropped_checkins() {
    const SEC: i64 = 1_000_000;
    let env = start("ABCDEFGHJKMN").await;
    let base = now().unix_micros();
    let ten_min_window = |start_offset_secs: i64| {
        Validity::new(
            Timestamp::from_unix_micros(base + start_offset_secs * SEC).unwrap(),
            Timestamp::from_unix_micros(base + (start_offset_secs + 600) * SEC).unwrap(),
        )
        .unwrap()
    };

    // Every generation has an exact 10-minute (600 s) lifetime bracketing wall-clock `base`,
    // so live `rustls::WebPkiClientVerifier` handshakes succeed while simulated `server_time`
    // advances through the 2/3 (400 s) renewal threshold three times in a row.
    {
        let mut s = env.server.state.lock().unwrap();
        s.enrol_validity = Some(ten_min_window(-360)); // renews at base + 40 s
        s.renew_validities.push_back(ten_min_window(-240)); // renews at base + 160 s
        s.renew_validities.push_back(ten_min_window(-120)); // renews at base + 280 s
        s.renew_validities.push_back(ten_min_window(-10)); // renews at base + 390 s
    }

    let mut config = CommsConfig {
        data_dir: data_dir("ten-min-live-renewal"),
        enrol: Some(enrol_config(&env, env.server.code, env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: super::super::tls::CryptoProfile::Default,
        trust_mode: super::super::tls::TrustMode::Pinned,
        require_hardware_key: false,
    };
    let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
    let mut ctx = boot(&config, &machine).await;
    config.enrol = None;

    let mut seen_leaves = std::collections::BTreeSet::new();
    seen_leaves.insert(ctx.current_leaf_der.clone().unwrap());

    // Drive 20 continuous check-ins every 20 simulated seconds across 3 forced renewal cycles.
    for step in 0..20i64 {
        let sim_now = Timestamp::from_unix_micros(base + step * 20 * SEC).unwrap();
        env.server.state.lock().unwrap().server_time = Some(sim_now);
        let outcome = ctx.round(sim_now).await;
        assert!(
            matches!(outcome, Round::Ok { .. }),
            "step {step}: expected zero dropped check-ins, got {outcome:?}"
        );
        seen_leaves.insert(ctx.current_leaf_der.clone().unwrap());
    }

    assert_eq!(ctx.certificate_generation, 3);
    assert_eq!(seen_leaves.len(), 4);
    {
        let s = env.server.state.lock().unwrap();
        assert_eq!(s.enrolments, 1);
        assert_eq!(s.renewals, 3);
        assert_eq!(s.check_ins.len(), 20);
    }

    // Restart from sealed storage and verify the latest renewed identity keeps checking in.
    let latest_leaf = ctx.current_leaf_der.clone();
    drop(ctx);
    let mut restarted = boot(&config, &machine).await;
    assert_eq!(restarted.current_leaf_der, latest_leaf);
    let after_restart = Timestamp::from_unix_micros(base + 380 * SEC).unwrap();
    env.server.state.lock().unwrap().server_time = Some(after_restart);
    assert!(matches!(
        restarted.round(after_restart).await,
        Round::Ok { .. }
    ));
    assert_eq!(env.server.state.lock().unwrap().check_ins.len(), 21);

    std::fs::remove_dir_all(config.data_dir).unwrap();
}
