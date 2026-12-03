//! The installer fixture invokes the same journal verifier as the installed MSI
//! action. Only OS registration, Authenticode and MSI execution are simulated.
use super::*;
use crate::comms::tests::Machine;
use crate::policy_cache::{MemoryProtector, Protector};
use crate::tamper::{StateStore, redeem::Device};
use palisade_proto::{
    events::TenantId,
    pki::{
        KeyStatus, TrustSet, TrustedKey, Validity,
        unlock::{
            Claims, Operations,
            recovery::{self as approval, RecoveryScope},
        },
    },
};

pub(super) fn trial_scope(
    prior: &UpdateManifest,
    candidate: &[u8],
    rollout: Uuid7,
) -> RecoveryScope {
    RecoveryScope {
        arch: prior.arch,
        transaction: approval::rollout_transaction(rollout, device(1)),
        source: (&release("0.2.0", prior.arch, candidate)).into(),
        destination: prior.into(),
    }
}

pub(super) struct RecoveryFixture {
    device: Device,
    machine: Machine,
    clock: StepClock,
}

impl RecoveryFixture {
    pub(super) fn new(dir: &Path, scope: &RecoveryScope, clock: StepClock) -> Self {
        let mut signer = SoftwareSigner::new();
        let alg = SignatureAlgorithm::Ed25519;
        let kid = signer.generate(KeyPurpose::UnlockToken, alg).unwrap();
        let validity = Validity::new(ts(-60), ts(86400)).unwrap();
        let mut trust = TrustSet::new(1, ts(-60), &[alg]).unwrap();
        trust
            .add_unlock_key(
                TrustedKey::new(
                    signer.public_key(&kid).unwrap(),
                    KeyPurpose::UnlockToken,
                    alg,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();
        let device = Device {
            device: device(1),
            tenant: TenantId(device(2).0),
            trust,
        };
        let grant = approval::sign(
            &Claims {
                kid,
                tenant: device.tenant,
                device: device.device,
                ops: Operations::DOWNGRADE,
                not_before: ts(-60),
                expires: ts(3600),
                nonce: [7; 16],
                issuer: device.device.0,
                reason: "installed rollback".into(),
                ticket: None,
                single_use: true,
            },
            scope,
            &signer,
        )
        .unwrap();
        let fixture = Self {
            device,
            machine: Machine(std::sync::Arc::new(MemoryProtector::new().unwrap())),
            clock,
        };
        recovery::RecoveryGrant::new(grant.into_bytes())
            .save(dir, scope.transaction, fixture.protector().as_ref())
            .unwrap();
        fixture
    }

    fn protector(&self) -> Box<dyn Protector> {
        Box::new(self.machine.clone())
    }

    pub(super) fn redeem(
        &self,
        dir: &Path,
        rollout: Uuid7,
        scope: &RecoveryScope,
        journal: crate::tamper::state::JournalRecovery,
    ) -> Result<(), String> {
        recovery::redeem_sealed(
            dir,
            rollout,
            scope,
            journal,
            || self.protector(),
            &self.clock,
            |_| Ok(Some(self.device.clone())),
        )
        .map_err(|e| e.to_string())
    }

    pub(super) fn revoke(&self, dir: &Path) {
        let store = StateStore::in_dir(dir, self.protector()).unwrap();
        store
            .update(|state| {
                state
                    .revoke_nonce([7; 16], ts(3600).unix_micros())
                    .map_err(std::io::Error::other)
            })
            .unwrap();
    }
}

pub(super) struct ReleaseVerifier;
impl ReleaseVerifier {
    pub(super) fn identity(version: AgentVersion) -> authenticode::RecoveryMsi {
        authenticode::RecoveryMsi {
            version,
            arch: Arch::current().unwrap(),
            product_code: format!("{{10000000-0000-4000-8000-{:012X}}}", version.minor),
            package_code: format!("{{20000000-0000-4000-8000-{:012X}}}", version.minor),
        }
    }
}
impl PackageVerifier for ReleaseVerifier {
    fn verify_package(
        &self,
        path: &Path,
        pin: &PublisherPin,
    ) -> Result<VerifiedPackage, PackageSignatureError> {
        let mut package = StubVerifier::ok().verify_package(path, pin)?;
        package.recovery_msi = match std::fs::read(path).unwrap().as_slice() {
            b"msi-v0.1.0" => Some(Self::identity(v("0.1.0"))),
            b"msi-v0.2.0-broken" | b"msi-v0.2.0" | b"fixture msi" => {
                Some(Self::identity(v("0.2.0")))
            }
            _ => None,
        };
        Ok(package)
    }
}

pub(super) struct RecoveryInstaller<V = ReleaseVerifier> {
    pub(super) verifier: V,
    pub(super) inner: MockMsi,
    pub(super) dir: PathBuf,
    pub(super) services: LinkedServices,
}

impl<V: PackageVerifier> MsiRunner for RecoveryInstaller<V> {
    fn run_msi(
        &mut self,
        path: &Path,
        mode: MsiInstallMode,
        timeout: Duration,
    ) -> Result<MsiExitCode, String> {
        if let MsiInstallMode::Recovery(id) = mode {
            assert_eq!(
                mode.msiexec_args(path)[4..],
                [
                    "REINSTALLMODE=amus",
                    "ALLOWDOWNGRADE=1",
                    &format!("PALISADE_RECOVERY={id}")
                ]
            );
            assert!(self.dir.join("recovery-redemptions.sealed").is_file());
            recovery::authorize(&self.dir, id, true, path, &self.services, &self.verifier)?;
        }
        self.inner.run_msi(path, mode, timeout)
    }
}

#[cfg(not(windows))] // The disposable fixture CA is intentionally absent from OS trust.
#[test]
fn signed_legacy_msi_reports_unsupported_before_detached_handoff() {
    let temp = TempDir::new("legacy-recovery-msi");
    let bytes =
        include_bytes!("../../../../palisade-fileid/tests/fixtures/installer/product-sha256.msi");
    let msi = temp.path().join("release.msi");
    std::fs::write(&msi, bytes).unwrap();
    let arch = Arch::current().unwrap();
    let prior = release("0.1.0", arch, bytes);
    let next = release("0.2.0", arch, bytes);
    let pin = PublisherPin::by_cn("Palisade Test Installer Signer");
    let verified = FileidMsiVerifier.verify_package(&msi, &pin).unwrap();
    assert!(verified.recovery_msi.is_none());
    let cache = RollbackCache::new(temp.path());
    cache
        .cache_previous_msi(prior.version, &msi, prior.sha256, ts(0))
        .unwrap();
    let mut launcher = HelperLauncherInstaller::new(temp.path(), &msi, prior.version, pin, 180)
        .with_staged_msi(msi.clone());
    let offer = offer("0.2.0", 100);
    launcher.set_offer_context(
        &offer,
        &prior,
        Some(RecoveryScope {
            arch,
            source: (&next).into(),
            destination: (&prior).into(),
            transaction: approval::rollout_transaction(offer.rollout, device(1)),
        }),
        Duration::from_secs(180),
        0,
    );
    assert!(
        launcher
            .install(&next)
            .unwrap_err()
            .contains("unsupported recovery")
    );
    assert!(!cache.update_dir().join("runner").exists());
    assert!(
        TransactionJournal::in_dir(temp.path())
            .load()
            .unwrap()
            .is_none()
    );
}

#[cfg(not(windows))]
#[path = "../../../../palisade-fileid/tests/common/msi.rs"]
mod msi;

#[cfg(not(windows))]
#[test]
#[ignore = "needs openssl and osslsigncode to generate disposable signed MSIs"]
fn signed_packages_recover_through_the_journal_and_installed_gate() {
    use msi::{Cell, MsiBuilder, Prop, key_col, s, str_col};
    use std::process::Command;
    let temp = TempDir::new("signed-recovery");
    let dir = temp.path();
    let run = |exe, args: &[&str]| {
        let result = Command::new(exe)
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{exe} exited {}", result.status);
    };
    run(
        "openssl",
        &[
            "req",
            "-new",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=Disposable Recovery Signer",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ],
    );
    let source = v("0.2.0");
    let destination = v("0.1.0");
    let arch = Arch::current().unwrap();
    let package = |version: AgentVersion, filename: &str| {
        let id = ReleaseVerifier::identity(version);
        let mut b = MsiBuilder::product(&[
            ("ProductVersion", &version.to_string()),
            ("ProductCode", &id.product_code),
        ]);
        b.summary_prop(
            7,
            Prop::Str(
                match arch {
                    Arch::Aarch64 => "Arm64;1033",
                    Arch::X86_64 => "x64;1033",
                }
                .into(),
            ),
        );
        b.summary_prop(9, Prop::Str(id.package_code));
        b.table(
            "Binary",
            &[("Name", key_col(72)), ("Data", msi::BINARY)],
            vec![vec![s("KeepTransport"), Cell::Stream]],
        );
        b.stream(
            "Binary.KeepTransport",
            include_bytes!("../../../../../packaging/wix/keep-service-transport.js").to_vec(),
        );
        b.table(
            "CustomAction",
            &[
                ("Action", key_col(72)),
                ("Type", msi::I2),
                ("Source", str_col(72, true)),
                ("Target", str_col(255, true)),
            ],
            vec![vec![
                s("AuthorizeRecoveryV2"),
                Cell::Int(0x1005),
                s("KeepTransport"),
                s("authorizeRecoveryV2"),
            ]],
        );
        b.table(
            "InstallExecuteSequence",
            &[
                ("Action", key_col(72)),
                ("Condition", str_col(255, true)),
                ("Sequence", msi::I2),
            ],
            vec![
                vec![
                    s("AuthorizeRecoveryV2"),
                    s("PALISADE_RECOVERY"),
                    Cell::Int(1400),
                ],
                vec![s("InstallInitialize"), Cell::Null, Cell::Int(1500)],
            ],
        );
        std::fs::write(dir.join("unsigned.msi"), b.build()).unwrap();
        run(
            "osslsigncode",
            &[
                "sign",
                "-certs",
                "cert.pem",
                "-key",
                "key.pem",
                "-h",
                "sha256",
                "-in",
                "unsigned.msi",
                "-out",
                filename,
            ],
        );
        std::fs::read(dir.join(filename)).unwrap()
    };
    let prior = package(destination, "prior.msi");
    let candidate = package(source, "candidate.msi");
    std::fs::remove_file(dir.join("key.pem")).unwrap();
    let mut plan = make_helper_plan(dir, "0.1.0", "0.2.0", &candidate, 2);
    plan.publisher_cn = Some("Disposable Recovery Signer".into());
    plan.rollback_manifest = release("0.1.0", arch, &prior);
    let scope = RecoveryScope {
        arch,
        transaction: approval::rollout_transaction(plan.rollout.unwrap(), device(1)),
        source: (&release("0.2.0", arch, &candidate)).into(),
        destination: (&plan.rollback_manifest).into(),
    };
    plan.recovery_scope = Some(scope);
    let cache = RollbackCache::new(dir);
    cache
        .cache_previous_msi(
            destination,
            &dir.join("prior.msi"),
            plan.rollback_manifest.sha256,
            ts(0),
        )
        .unwrap();
    // Close the window after the real verifier accepts both signed packages.
    let helper_exe = dir.join("test-helper");
    std::fs::write(&helper_exe, b"unused").unwrap();
    let mut launcher = HelperLauncherInstaller::new(
        dir,
        helper_exe,
        destination,
        PublisherPin::by_cn("Disposable Recovery Signer"),
        180,
    )
    .with_staged_msi(dir.join("candidate.msi"));
    let target = release("0.2.0", arch, &candidate);
    let mut update_offer = offer("0.2.0", 100);
    update_offer.rollout = plan.rollout.unwrap();
    launcher.set_offer_context(
        &update_offer,
        &plan.rollback_manifest,
        Some(scope),
        Duration::from_secs(180),
        0,
    );
    let staged_plan = dir.join(format!(
        "update/runner/v0_2_0-{}/plan.json",
        std::process::id()
    ));
    assert!(
        !launcher
            .install_if(&target, &|| !staged_plan.exists())
            .unwrap()
    );
    assert_eq!(
        HelperPlan::load(&staged_plan).unwrap().recovery_scope,
        Some(scope)
    );

    let clock = StepClock::new(1_800_000_000);
    let fixture = std::rc::Rc::new(RecoveryFixture::new(dir, &scope, clock.clone()));
    let (mut services, installed) = LinkedServices::new(destination);
    services.recovery = Some(fixture.clone());
    let mut gate = LinkedServices::new(destination).0;
    gate.installed = installed.clone();
    gate.recovery = Some(fixture);
    let msi = RecoveryInstaller {
        verifier: FileidMsiVerifier,
        services: gate,
        dir: dir.into(),
        inner: MockMsi {
            upgrade_version: source,
            rollback_version: destination,
            installed_version_sink: installed,
            upgrade_exit: MsiExitCode::Success,
            rollback_exit: MsiExitCode::Success,
            calls: vec![],
            corrupt_store_file: None,
        },
    };
    let mut runner = UpdaterRunner::new(
        services,
        msi,
        MockProbe {
            polls: 0,
            healthy_after_poll: None,
            unhealthy_state: Health::default(),
        },
        FileidMsiVerifier,
        clock.clone(),
        clock,
    );
    let outcome = runner.apply(&plan);
    assert_eq!(
        outcome.state,
        UpdateState::RolledBack,
        "{:?}",
        outcome.reason
    );
    assert_eq!(
        runner.msi().inner.calls[1],
        (
            cache.previous_msi_path(),
            MsiInstallMode::Recovery(scope.transaction)
        )
    );
}
