//! Server CA pin overlap across a fleet of independently enrolled agents.

use super::*;

#[derive(Clone, Debug)]
struct Machine(Arc<MemoryProtector>);

impl Protector for Machine {
    fn protect(&self, data: &[u8], purpose: &[u8]) -> std::io::Result<Vec<u8>> {
        self.0.protect(data, purpose)
    }

    fn unprotect(&self, data: &[u8], purpose: &[u8]) -> std::io::Result<Vec<u8>> {
        self.0.unprotect(data, purpose)
    }
}

async fn boot(config: &CommsConfig, machine: &Machine) -> CheckInContext {
    let (identity, store) = load_or_enrol(
        config,
        Box::new(machine.clone()),
        device_facts("rotation-test").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let mut ctx = context(&identity, store, config, None, None, now()).unwrap();
    ctx.repo = None;
    ctx
}

async fn checkin(ctx: &mut CheckInContext, changed: bool) {
    let result = ctx.round(now()).await;
    assert!(
        matches!(result, Round::Ok { trust_updated, .. } if trust_updated == changed),
        "{result:?}"
    );
}

fn rotation_sets(pki: &mut Pki, new_pin: Sha256Hex) {
    let alg = SignatureAlgorithm::EcdsaP384Sha384;
    let delegate = pki.signer.generate(KeyPurpose::TrustSet, alg).unwrap();
    let trusted = TrustedKey::new(
        pki.signer.public_key(&delegate).unwrap(),
        KeyPurpose::TrustSet,
        alg,
        KeyStatus::Active,
        window(-1, 300),
    )
    .unwrap();
    let unknown = pki.signer.generate(KeyPurpose::TrustSet, alg).unwrap();
    let old = pki.pin();
    pki.trust_sets.clear();
    for (version, pins, signer) in [
        (1, vec![old], pki.root.kid()),
        (2, vec![old, new_pin], delegate),
        (3, vec![new_pin], delegate),
        (4, vec![old], unknown),
    ] {
        let mut manifest = pki.manifest(version, &pins);
        manifest.add_trust_key(trusted.clone()).unwrap();
        pki.trust_sets.push(
            SignedTrustSet::sign(&manifest, &pki.signer, &[signer])
                .unwrap()
                .encode(),
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_hundred_agents_keep_working_through_pin_rotation_and_restart() {
    let replacement = Pki::new();
    let mut old = Pki::new();
    rotation_sets(&mut old, replacement.pin());
    let env = start_with_pki("ABCDEFGHJKMN", old).await;
    let old_tls = env.agent_tls.load_full();
    let new_tls = tls_config(&replacement, Some(&env.server.pki.issuing));
    let root = data_dir("server-pin-rotation");
    let mut fleet = Vec::new();
    for i in 0..100 {
        let mut config = CommsConfig {
            data_dir: root.join(i.to_string()),
            enrol: Some(enrol_config(&env, env.server.code, env.server.pki.pin())),
            proxy: None,
            no_proxy: Vec::new(),
        };
        let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
        let ctx = boot(&config, &machine).await;
        config.enrol = None;
        fleet.push((config, machine, ctx));
    }

    // Simulate a full/unwritable store on one machine during staging.
    env.server.state.lock().unwrap().trust_version = 2;
    let (config, machine, ctx) = &mut fleet[0];
    let tmp = config
        .data_dir
        .join(identity::IDENTITY_FILE)
        .with_extension("tmp");
    std::fs::create_dir(&tmp).unwrap();
    checkin(ctx, false).await;
    assert_eq!(ctx.anchor.trust_version(), 1);
    assert_eq!(ctx.trust.load().trust_version(), 1);
    *ctx = boot(config, machine).await;
    assert_eq!(ctx.anchor.trust_version(), 1);
    env.agent_tls.store(new_tls.clone());
    assert!(
        matches!(ctx.round(now()).await, Round::Retry { reason, .. } if reason.contains(tls::PIN_MISMATCH))
    );
    env.agent_tls.store(old_tls.clone());
    std::fs::remove_dir(&tmp).unwrap();

    // Every device fetches the delegated overlap manifest over the old chain.
    for (config, machine, ctx) in &mut fleet {
        checkin(ctx, true).await;
        *ctx = boot(config, machine).await;
        checkin(ctx, false).await;
        assert_eq!(ctx.anchor.trust_version(), 2);
    }

    // Switch the server chain on the same endpoint while both pins are trusted.
    env.agent_tls.store(new_tls.clone());
    for (_, _, ctx) in &mut fleet {
        checkin(ctx, false).await;
    }
    env.server.state.lock().unwrap().trust_version = 3;
    for (config, machine, ctx) in &mut fleet {
        checkin(ctx, true).await;
        *ctx = boot(config, machine).await;
        assert_eq!(ctx.anchor.trust_version(), 3);
    }

    env.agent_tls.store(old_tls);
    for (_, _, ctx) in &mut fleet {
        assert!(
            matches!(ctx.round(now()).await, Round::Retry { reason, .. } if reason.contains(tls::PIN_MISMATCH))
        );
    }
    env.agent_tls.store(new_tls);
    for (_, _, ctx) in &mut fleet {
        checkin(ctx, false).await;
    }
    // A later manifest signed by an unknown key cannot undo pin retirement.
    env.server.state.lock().unwrap().trust_version = 4;
    let (config, machine, ctx) = &mut fleet[0];
    checkin(ctx, false).await;
    *ctx = boot(config, machine).await;
    assert_eq!(ctx.anchor.trust_version(), 3);
    checkin(ctx, false).await;
    let state = env.server.state.lock().unwrap();
    assert_eq!(state.last_checkin.as_ref().unwrap().trust_version, 3);
    assert_eq!(state.enrolments, 100);
    drop(state);
    std::fs::remove_dir_all(root).unwrap();
}
