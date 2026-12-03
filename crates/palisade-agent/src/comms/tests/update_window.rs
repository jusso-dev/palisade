//! Signed group update policy at the enrolled installer's handoff.

use super::*;
use crate::update::{
    FileidMsiVerifier, Installer, PackageSignatureError, PackageVerifier, PublisherPin,
    VerifiedPackage,
};
use palisade_core::platform::{Clock, MonotonicTime, UtcTime};
use palisade_policy::model::{UpdateMode, UpdateSettings, UpdateTarget, UpdateWindow};
use palisade_proto::update::{
    AgentVersion, Arch, Channel, PackageDigests, SignedManifest, UpdateManifest, UpdateOffer,
    UpdateRoot, UpdateState,
};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Default)]
struct VerificationClock(Arc<AtomicU64>);

impl Clock for VerificationClock {
    fn now_utc(&self) -> UtcTime {
        UtcTime(now().unix_micros())
    }

    fn monotonic(&self) -> MonotonicTime {
        MonotonicTime(self.0.load(Ordering::SeqCst))
    }
}

impl PackageVerifier for VerificationClock {
    fn verify_package(
        &self,
        path: &Path,
        pin: &PublisherPin,
    ) -> Result<VerifiedPackage, PackageSignatureError> {
        let bytes = std::fs::read(path).unwrap();
        let verified = FileidMsiVerifier::verify_bytes(&bytes, pin)?;
        // The last millisecond of verification can straddle the closing boundary.
        self.0.fetch_add(1_000, Ordering::SeqCst);
        Ok(verified)
    }
}

struct Handoffs(Arc<Mutex<Vec<AgentVersion>>>);

impl Installer for Handoffs {
    fn install(&mut self, manifest: &UpdateManifest) -> Result<(), String> {
        self.0.lock().unwrap().push(manifest.version);
        Ok(())
    }

    fn roll_back(&mut self) -> Result<(), String> {
        unreachable!()
    }
}

async fn offer_at(
    ctx: &mut CheckInContext,
    server: &Server,
    micros: i64,
    version: AgentVersion,
) -> Round {
    let at = Timestamp::from_unix_micros(micros).unwrap();
    {
        let mut state = server.state.lock().unwrap();
        state.server_time = Some(at);
        state.update_offer = Some(UpdateOffer {
            version,
            rollout: uuid("019a0000-0000-7000-8000-00000000f001"),
            percent: 100,
        });
    }
    ctx.round(at).await
}

#[tokio::test]
async fn signed_update_window_and_pin_gate_installer_across_reconnect() {
    check_signed_window(jiff::tz::TimeZone::UTC, 0).await;
}

#[tokio::test]
async fn signed_device_local_window_gates_installer_across_reconnect() {
    // Monday 01:00 in Kathmandu is still Sunday in UTC.
    check_signed_window(jiff::tz::TimeZone::get("Asia/Kathmandu").unwrap(), 345).await;
}

async fn check_signed_window(zone: jiff::tz::TimeZone, offset_minutes: i64) {
    use crate::policy_cache::BoundedSink;
    use palisade_policy::scope::Weekday;

    let mut pki = Pki::new();
    let key = pki
        .signer
        .generate(
            KeyPurpose::UpdateSigning,
            SignatureAlgorithm::EcdsaP384Sha384,
        )
        .unwrap();
    let root = UpdateRoot::new(1, 1, vec![pki.signer.public_key(&key).unwrap()]).unwrap();
    let mut trust = pki.manifest(1, &[pki.pin()]);
    trust.set_update_root(root.pointer().unwrap());
    pki.trust_sets[0] = SignedTrustSet::sign(&trust, &pki.signer, &[pki.root.kid()])
        .unwrap()
        .encode();
    let env = start_with_pki("ABCDEFGHJKMN", pki).await;
    let dir = data_dir(&format!("update-window-{offset_minutes}"));
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, env.server.code, env.server.pki.pin())),
        ..Default::default()
    };
    let clock = VerificationClock::default();
    let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
    let cache = Arc::new(PolicyCache::unenrolled(
        Default::default(),
        Arc::new(BoundedSink::default()),
    ));
    let comms = subsystem::CommsSubsystem::new(
        config,
        Box::new(move || Ok(Box::new(machine.clone()))),
        Arc::new(clock.clone()),
        "update-host".into(),
    )
    .with_enrolling_cache(cache.clone());
    let mut ctx = comms.start().await.unwrap();
    let installed = Arc::new(Mutex::new(Vec::new()));
    ctx.update = Some(
        ctx.update
            .take()
            .unwrap()
            .with_arch(Some(Arch::X86_64))
            .with_publisher_pin(PublisherPin::by_cn("Palisade Test Installer Signer"))
            .with_device_probe(Box::new(zone))
            .with_verifier(Box::new(clock.clone()))
            .with_installer(Box::new(Handoffs(installed.clone()))),
    );

    let running = AgentVersion::running(env!("CARGO_PKG_VERSION")).unwrap();
    let pinned = AgentVersion {
        patch: running.patch + 1,
        ..running
    };
    let newer = AgentVersion {
        patch: pinned.patch + 1,
        ..pinned
    };
    let (hash, envelope) = policy_envelope_for(
        &env.server.pki,
        5,
        palisade_policy::bundle::TargetScope::Group(uuid(GROUP)),
        |doc| {
            doc.policy.settings.update = Some(UpdateSettings {
                mode: UpdateMode::Auto,
                target: UpdateTarget::Pinned {
                    pinned_version: pinned.to_string(),
                },
                window: vec![UpdateWindow {
                    days: vec![Weekday::Sun],
                    start_hour: 23,
                    end_hour: 1,
                }],
                ..Default::default()
            });
        },
    );
    // Next Sunday's 23:00 local time, within the enrolled certificates' validity.
    // Unix day 0 is Thursday, Sunday is day 3 (and every seventh day after).
    let today = now().unix_micros().div_euclid(DAY);
    let sunday = today + 1 + (3 - (today + 1)).rem_euclid(7);
    let hour = DAY / 24;
    let open = sunday * DAY + 23 * hour - offset_minutes * (hour / 60);
    let close = open + 2 * hour;
    let msi =
        include_bytes!("../../../../palisade-fileid/tests/fixtures/installer/product-sha256.msi");
    let old_msi =
        include_bytes!("../../../../palisade-fileid/tests/fixtures/installer/product-dse.msi");
    {
        let mut state = env.server.state.lock().unwrap();
        state.policy = Some((5, hash, envelope));
        state.update_root = Some(root.encode().unwrap());
        for (serial, version, bytes) in [
            (1, running, old_msi.as_slice()),
            (2, pinned, msi.as_slice()),
            (3, newer, msi.as_slice()),
        ] {
            let digests = PackageDigests::of(bytes);
            let manifest = UpdateManifest {
                manifest_version: serial,
                version,
                channel: Channel::Stable,
                arch: Arch::X86_64,
                min_from_version: running,
                requires_reboot: false,
                sha256: digests.sha256,
                sha512: digests.sha512,
                size: digests.size,
                release_notes_url: None,
                issued_at: now(),
                expires_at: Timestamp::from_unix_micros(close + 15 * DAY).unwrap(),
            };
            let signed = SignedManifest::sign(&manifest, &env.server.pki.signer, &[key]).unwrap();
            let query = format!("version={version}&arch=x86_64");
            state
                .update_manifests
                .insert(query.clone(), signed.encode().unwrap());
            state.update_packages.insert(query, bytes.to_vec());
        }
    }
    let assert_blocked = |ctx: &CheckInContext, version, reason| {
        let report = ctx.update.as_ref().unwrap().pending_report().unwrap();
        assert_eq!(
            (report.version, report.state),
            (version, UpdateState::Blocked),
            "{report:?}"
        );
        assert!(report.reason.unwrap().as_str().contains(reason));
        assert!(installed.lock().unwrap().is_empty());
    };

    let first = offer_at(&mut ctx, &env.server, open - 1, pinned).await;
    assert!(
        matches!(
            first,
            Round::Ok {
                policy_updated: true,
                ..
            }
        ),
        "{first:?}"
    );
    assert_eq!(cache.current().policy_version(), 5);
    assert_blocked(&ctx, pinned, "outside the maintenance window");

    env.server
        .state
        .lock()
        .unwrap()
        .checkin_failures
        .push_back((503, None));
    assert!(matches!(
        offer_at(&mut ctx, &env.server, open, pinned).await,
        Round::Retry { .. }
    ));
    // Reconnect at the exclusive end, with the same pinned release still offered.
    assert!(matches!(
        offer_at(&mut ctx, &env.server, close, pinned).await,
        Round::Ok { .. }
    ));
    assert!(installed.lock().unwrap().is_empty());
    assert_eq!(
        clock.monotonic().0,
        0,
        "reconnect outside the window reached verification"
    );

    let next_open = open + 7 * DAY;
    let next_close = close + 7 * DAY;
    assert!(matches!(
        offer_at(&mut ctx, &env.server, next_open + hour, newer).await,
        Round::Ok { .. }
    ));
    assert_blocked(&ctx, newer, "policy pins version");
    assert_eq!(clock.monotonic().0, 0, "wrong release reached verification");

    // Rollback and candidate verification each take one millisecond. The
    // candidate verifier returns at exactly 01:00 local time.
    assert!(matches!(
        offer_at(&mut ctx, &env.server, next_close - 2_000, pinned).await,
        Round::Ok { .. }
    ));
    assert_eq!(
        clock.monotonic().0,
        2_000,
        "both signed MSIs reached verification"
    );
    assert!(
        installed.lock().unwrap().is_empty(),
        "window closed during verification"
    );
    assert_blocked(&ctx, pinned, "outside the maintenance window");

    assert!(matches!(
        offer_at(&mut ctx, &env.server, next_open + 7 * DAY, pinned).await,
        Round::Ok { .. }
    ));
    assert_eq!(*installed.lock().unwrap(), [pinned]);
    assert_eq!(
        ctx.update.as_ref().unwrap().pending_report().unwrap().state,
        UpdateState::Installing
    );
    std::fs::remove_dir_all(dir).unwrap();
}
