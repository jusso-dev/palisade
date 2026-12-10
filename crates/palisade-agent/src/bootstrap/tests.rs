use std::path::PathBuf;

use palisade_core::test_util::{MockFile, MockFileSystem, MockRegistry};
use palisade_fileid::fsctx::{
    acl::{Ace, mask},
    sid::{Sid, well_known},
};

use super::*;
use crate::policy_cache::protect::MemoryProtector;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp(tag: &str) -> Dir {
    let dir = std::env::temp_dir().join(format!(
        "palisade-agent-bootstrap-{tag}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    Dir(dir)
}

fn locked() -> Vec<u8> {
    SecurityDescriptor::new(
        Some(well_known::LOCAL_SYSTEM),
        Some(vec![
            Ace::allow(well_known::LOCAL_SYSTEM, mask::FILE_ALL_ACCESS),
            Ace::allow(well_known::ADMINISTRATORS, mask::FILE_ALL_ACCESS),
        ]),
    )
    .to_self_relative()
    .unwrap()
}

fn writable_by(sid: Sid) -> Vec<u8> {
    SecurityDescriptor::new(
        Some(well_known::LOCAL_SYSTEM),
        Some(vec![
            Ace::allow(well_known::LOCAL_SYSTEM, mask::FILE_ALL_ACCESS),
            Ace::allow(sid, mask::FILE_ALL_ACCESS),
        ]),
    )
    .to_self_relative()
    .unwrap()
}

/// Descriptors for the data folder and the handoff file. `None` means
/// unreadable.
fn descriptors(dir: &Path, dir_sd: Option<Vec<u8>>, file_sd: Option<Vec<u8>>) -> MockFileSystem {
    let mut fs = MockFileSystem::new();
    let mut d = MockFile::directory();
    if let Some(sd) = dir_sd {
        d = d.descriptor(sd);
    }
    fs.insert(&dir.to_string_lossy(), d);
    let mut f = MockFile::new(Vec::new());
    if let Some(sd) = file_sd {
        f = f.descriptor(sd);
    }
    fs.insert(&dir.join(HANDOFF_FILE).to_string_lossy(), f);
    fs
}

const TOKEN: &str = "pal-ABCDEF123456-xyz";

#[test]
fn tokens_are_one_safe_word_and_never_printed() {
    let token = EnrollToken::parse(&format!("  {TOKEN}\r\n")).unwrap();
    assert_eq!(token.expose(), TOKEN);
    let shown = format!("{token:?}");
    assert!(!shown.contains(TOKEN));
    assert!(shown.contains(&TOKEN.len().to_string()));
    for bad in [
        "",
        "   ",
        "two words",
        "quote\"d",
        "semi;colon",
        "line\nbreak",
        "tab\tbed",
        "ünïcode",
    ] {
        assert_eq!(
            EnrollToken::parse(bad),
            Err(HandoffProblem::Malformed),
            "{bad:?}"
        );
    }
    assert!(EnrollToken::parse(&"a".repeat(MAX_TOKEN_BYTES)).is_ok());
    assert!(EnrollToken::parse(&"a".repeat(MAX_TOKEN_BYTES + 1)).is_err());
    assert!(EnrollToken::parse("a-b.c_d~e+f/g=h:i").is_ok());
    for problem in [
        HandoffProblem::Unprotected,
        HandoffProblem::Malformed,
        HandoffProblem::Unreadable,
    ] {
        assert!(!problem.to_string().is_empty());
    }
}

#[test]
fn a_protected_handoff_is_stored_protected_and_deleted() {
    let dir = temp("stored");
    fs::write(dir.0.join(HANDOFF_FILE), format!("{TOKEN}\n")).unwrap();
    let mock = descriptors(&dir.0, Some(locked()), Some(locked()));
    let protector = MemoryProtector::new().unwrap();

    assert_eq!(
        take_handoff(&mock, &protector, &dir.0).unwrap(),
        Handoff::Stored
    );
    assert!(!dir.0.join(HANDOFF_FILE).exists());
    let stored = fs::read(dir.0.join(PROTECTED_FILE)).unwrap();
    assert!(!stored.windows(TOKEN.len()).any(|w| w == TOKEN.as_bytes()));
    assert!(!dir.0.join("enroll.token.tmp").exists());

    let token = load_token(&protector, &dir.0).unwrap().unwrap();
    assert_eq!(token.expose(), TOKEN);
    // Another machine (another key) cannot read it.
    let other = MemoryProtector::new().unwrap();
    assert!(load_token(&other, &dir.0).is_err());

    // Nothing more to take over.
    assert_eq!(
        take_handoff(&mock, &protector, &dir.0).unwrap(),
        Handoff::Absent
    );
    consume_token(&dir.0).unwrap();
    assert!(load_token(&protector, &dir.0).unwrap().is_none());
    // Consuming twice is fine.
    consume_token(&dir.0).unwrap();
}

#[test]
fn an_unprotected_handoff_is_deleted_and_not_used() {
    for (tag, dir_sd, file_sd) in [
        (
            "file-users",
            Some(locked()),
            Some(writable_by(well_known::USERS)),
        ),
        (
            "dir-everyone",
            Some(writable_by(well_known::EVERYONE)),
            Some(locked()),
        ),
        ("file-unreadable", Some(locked()), None),
        ("dir-unreadable", None, Some(locked())),
        ("file-garbage", Some(locked()), Some(vec![1, 2, 3])),
    ] {
        let dir = temp(tag);
        fs::write(dir.0.join(HANDOFF_FILE), TOKEN).unwrap();
        let mock = descriptors(&dir.0, dir_sd, file_sd);
        let protector = MemoryProtector::new().unwrap();
        assert_eq!(
            take_handoff(&mock, &protector, &dir.0).unwrap(),
            Handoff::Refused(HandoffProblem::Unprotected),
            "{tag}"
        );
        assert!(!dir.0.join(HANDOFF_FILE).exists(), "{tag}");
        assert!(!dir.0.join(PROTECTED_FILE).exists(), "{tag}");
    }
}

#[test]
fn a_malformed_handoff_is_deleted_and_not_used() {
    for (tag, content) in [
        ("empty", Vec::new()),
        ("spaces", b"two words".to_vec()),
        ("binary", vec![0xff, 0xfe, 0x00]),
        ("huge", vec![b'a'; MAX_TOKEN_BYTES + 3]),
    ] {
        let dir = temp(tag);
        fs::write(dir.0.join(HANDOFF_FILE), content).unwrap();
        let mock = descriptors(&dir.0, Some(locked()), Some(locked()));
        let protector = MemoryProtector::new().unwrap();
        assert_eq!(
            take_handoff(&mock, &protector, &dir.0).unwrap(),
            Handoff::Refused(HandoffProblem::Malformed),
            "{tag}"
        );
        assert!(!dir.0.join(HANDOFF_FILE).exists(), "{tag}");
        assert!(!dir.0.join(PROTECTED_FILE).exists(), "{tag}");
    }
}

#[test]
fn a_handoff_that_cannot_be_stored_stays_for_the_next_start() {
    let dir = temp("unstored");
    fs::write(dir.0.join(HANDOFF_FILE), TOKEN).unwrap();
    // A directory where the protected copy should go makes the rename fail.
    fs::create_dir(dir.0.join(PROTECTED_FILE)).unwrap();
    fs::write(dir.0.join(PROTECTED_FILE).join("x"), b"x").unwrap();
    let mock = descriptors(&dir.0, Some(locked()), Some(locked()));
    let protector = MemoryProtector::new().unwrap();
    let error = take_handoff(&mock, &protector, &dir.0).unwrap_err();
    assert!(!error.to_string().contains(TOKEN));
    assert!(dir.0.join(HANDOFF_FILE).exists());
}

#[test]
fn stashing_needs_a_protected_folder() {
    let dir = temp("stash");
    let token = EnrollToken::parse(TOKEN).unwrap();
    let protector = MemoryProtector::new().unwrap();

    for dir_sd in [None, Some(writable_by(well_known::AUTHENTICATED_USERS))] {
        let mock = descriptors(&dir.0, dir_sd, None);
        let error = stash_token(&mock, &protector, &dir.0, &token).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(!error.to_string().contains(TOKEN));
        assert!(!dir.0.join(PROTECTED_FILE).exists());
    }

    let mock = descriptors(&dir.0, Some(locked()), None);
    stash_token(&mock, &protector, &dir.0, &token).unwrap();
    assert_eq!(
        load_token(&protector, &dir.0).unwrap().unwrap().expose(),
        TOKEN
    );
    // A second stash (a repair or reinstall with a new token) replaces it.
    let newer = EnrollToken::parse("newer-token").unwrap();
    stash_token(&mock, &protector, &dir.0, &newer).unwrap();
    assert_eq!(
        load_token(&protector, &dir.0).unwrap().unwrap().expose(),
        "newer-token"
    );
}

#[test]
fn a_damaged_stored_token_is_an_error_not_a_token() {
    let dir = temp("damaged");
    let protector = MemoryProtector::new().unwrap();
    fs::write(dir.0.join(PROTECTED_FILE), b"not a protected blob").unwrap();
    assert!(load_token(&protector, &dir.0).is_err());
    fs::write(
        dir.0.join(PROTECTED_FILE),
        protector.protect(b"two words", TOKEN_PURPOSE).unwrap(),
    )
    .unwrap();
    assert_eq!(
        load_token(&protector, &dir.0).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    // Protected for another purpose.
    fs::write(
        dir.0.join(PROTECTED_FILE),
        protector.protect(TOKEN.as_bytes(), b"other").unwrap(),
    )
    .unwrap();
    assert!(load_token(&protector, &dir.0).is_err());
    fs::write(dir.0.join(PROTECTED_FILE), vec![0u8; 20_000]).unwrap();
    assert!(load_token(&protector, &dir.0).is_err());
}

fn registry(values: &[(&str, RegistryValue)]) -> MockRegistry {
    let mut reg = MockRegistry::new();
    for (name, value) in values {
        reg.set_value(Hive::LocalMachine, SETTINGS_KEY, name, value.clone());
    }
    reg
}

fn s(text: &str) -> RegistryValue {
    RegistryValue::String(text.to_owned())
}

#[test]
fn install_settings_are_read_and_checked() {
    let (settings, problems) = InstallSettings::read(&registry(&[
        ("ServerUrl", s("https://palisade.example/")),
        ("GroupKey", s("lab")),
        ("Proxy", s("system")),
        ("Mode", s("enforce")),
    ]))
    .unwrap();
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(
        settings,
        InstallSettings {
            server_url: Some("https://palisade.example/".into()),
            group_key: Some("lab".into()),
            proxy: Some("system".into()),
            mode: Some(Mode::Enforce),
            skip_enroll: false,
            ..InstallSettings::default()
        }
    );
    for (name, mode) in [
        ("disabled", Mode::Disabled),
        ("monitor", Mode::Monitor),
        ("audit", Mode::Audit),
        ("learning", Mode::Learning),
        ("enforce", Mode::Enforce),
    ] {
        assert_eq!(mode_from_name(name), Some(mode));
    }

    let (bad, problems) = InstallSettings::read(&registry(&[
        ("ServerUrl", s("http://palisade.example/")),
        ("Mode", s("damaged")),
        ("GroupKey", RegistryValue::Dword(1)),
        ("Proxy", s("")),
        ("SkipEnroll", s("1")),
    ]))
    .unwrap();
    assert_eq!(
        bad,
        InstallSettings {
            skip_enroll: true,
            ..InstallSettings::default()
        }
    );
    assert_eq!(problems.len(), 3, "{problems:?}");

    let (none, problems) = InstallSettings::read(&MockRegistry::new()).unwrap();
    assert_eq!(none, InstallSettings::default());
    assert!(problems.is_empty());
    assert!(!is_https("https://"));
    assert!(is_https("HTTPS://x"));
}

#[test]
fn the_bootstrap_says_what_enrolment_does_next() {
    let server = || InstallSettings {
        server_url: Some("https://palisade.example/".into()),
        ..InstallSettings::default()
    };
    let cases = [
        (
            InstallSettings {
                skip_enroll: true,
                ..server()
            },
            true,
            NextStep::Offline,
        ),
        (InstallSettings::default(), true, NextStep::NeedsServer),
        (server(), false, NextStep::NeedsToken),
        (server(), true, NextStep::Enrol),
    ];
    for (settings, token_waiting, want) in cases {
        let b = Bootstrap {
            settings,
            token_waiting,
        };
        assert_eq!(b.next_step(), want, "{b:?}");
    }

    let dir = temp("bootstrap");
    let reg = registry(&[("ServerUrl", s("https://palisade.example/"))]);
    let (b, _) = Bootstrap::read(&reg, &dir.0).unwrap();
    assert_eq!(b.next_step(), NextStep::NeedsToken);
    fs::write(dir.0.join(PROTECTED_FILE), b"x").unwrap();
    let (b, _) = Bootstrap::read(&reg, &dir.0).unwrap();
    assert_eq!(b.next_step(), NextStep::Enrol);
}

#[test]
fn proxy_credentials_are_validated_redacted_and_dpapi_stashed() {
    let creds = ProxyCredentials::parse("svc-agent:s3cr3t:with:colons").unwrap();
    assert_eq!(creds.username(), "svc-agent");
    assert_eq!(creds.password(), "s3cr3t:with:colons");
    let dbg = format!("{creds:?}");
    assert!(!dbg.contains("svc-agent"));
    assert!(!dbg.contains("s3cr3t"));
    assert_eq!(
        creds.basic_header().as_str(),
        "Basic c3ZjLWFnZW50OnMzY3IzdDp3aXRoOmNvbG9ucw=="
    );

    for bad in [
        "",
        "no-colon",
        ":missing-user",
        "missing-pass:",
        "bad\nuser:pass",
        "user:bad\0pass",
    ] {
        let err = ProxyCredentials::parse(bad).unwrap_err();
        if !bad.is_empty() {
            assert!(!err.to_string().contains(bad));
        }
    }
    assert!(ProxyCredentials::from_parts("user:colon", "pass").is_err());

    let dir = temp("proxy-auth");
    let protector = MemoryProtector::new().unwrap();
    let unprotected = descriptors(&dir.0, Some(writable_by(well_known::USERS)), None);
    let err = stash_proxy_credentials(&unprotected, &protector, &dir.0, &creds).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(!dir.0.join(PROXY_AUTH_FILE).exists());

    let protected_fs = descriptors(&dir.0, Some(locked()), None);
    stash_proxy_credentials(&protected_fs, &protector, &dir.0, &creds).unwrap();
    let raw = fs::read(dir.0.join(PROXY_AUTH_FILE)).unwrap();
    assert!(!raw.windows(9).any(|w| w == b"svc-agent"));
    assert!(!raw.windows(6).any(|w| w == b"s3cr3t"));

    let loaded = load_proxy_credentials(&protector, &dir.0).unwrap().unwrap();
    assert_eq!(loaded, creds);
    // Distinct DPAPI purpose: cannot be loaded as an enrolment token.
    assert!(protector.unprotect(&raw, TOKEN_PURPOSE).is_err());
    consume_proxy_credentials(&dir.0).unwrap();
    assert!(
        load_proxy_credentials(&protector, &dir.0)
            .unwrap()
            .is_none()
    );
}

#[test]
fn extended_install_settings_cover_all_issue_57_properties() {
    let (settings, problems) = InstallSettings::read(&registry(&[
        ("ServerUrl", s("https://palisade.example/")),
        ("GoldenImage", s("1")),
        ("Tags", s("env=prod, dept=finance, owner=secops")),
        (
            "Relays",
            s("https://relay1.example:8443, https://relay2.example"),
        ),
        ("TelemetryLevel", s("minimal")),
        ("InitialMode", s("inherit")),
        ("LogLevel", s("debug")),
        ("AllowCustomDir", s("1")),
        ("InstallDir", s(r"D:\Security\Palisade")),
    ]))
    .unwrap();
    assert!(problems.is_empty(), "{problems:?}");
    assert!(settings.golden_image);
    assert_eq!(settings.tags.get("env").map(String::as_str), Some("prod"));
    assert_eq!(
        settings.tags.get("dept").map(String::as_str),
        Some("finance")
    );
    assert_eq!(
        settings.tags.get("owner").map(String::as_str),
        Some("secops")
    );
    assert_eq!(
        settings.relays,
        vec![
            "https://relay1.example:8443".to_owned(),
            "https://relay2.example".to_owned()
        ]
    );
    assert_eq!(settings.telemetry_level, Some(TelemetryLevel::Minimal));
    assert_eq!(settings.initial_mode, Some(InitialMode::Inherit));
    assert_eq!(settings.log_level, Some(LogLevel::Debug));
    assert!(settings.allow_custom_dir);
    assert_eq!(
        settings.install_dir.as_deref(),
        Some(r"D:\Security\Palisade")
    );

    // INSTALLDIR without ALLOWCUSTOMDIR=1 is ignored; bad values report problems.
    let (bad, problems) = InstallSettings::read(&registry(&[
        ("Tags", s("broken-tag, =empty, ok=yes")),
        ("Relays", s("http://plain.example, https://good.example")),
        ("TelemetryLevel", s("verbose")),
        ("InitialMode", s("enforce")),
        ("LogLevel", s("loud")),
        ("InstallDir", s(r"C:\Temp\Evil")),
    ]))
    .unwrap();
    assert_eq!(bad.tags.len(), 1);
    assert_eq!(bad.tags.get("ok").map(String::as_str), Some("yes"));
    assert_eq!(bad.relays, vec!["https://good.example".to_owned()]);
    assert_eq!(bad.telemetry_level, None);
    assert_eq!(bad.initial_mode, None);
    assert_eq!(bad.log_level, None);
    assert!(!bad.allow_custom_dir);
    assert_eq!(bad.install_dir, None);
    assert!(problems.len() >= 6, "{problems:?}");
}

#[test]
fn ppl_install_setting_defaults_off_and_rejects_bad_values() {
    use crate::ppl::{self, PplRequest, Protection, Unprotected};
    // Missing: off, no problem reported.
    let (none, problems) = InstallSettings::read(&MockRegistry::new()).unwrap();
    assert_eq!(none.enable_ppl, PplRequest::Off);
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(
        ppl::decide(none.enable_ppl, ppl::BUILT_WITH_PPL),
        Protection::Unprotected(Unprotected::NotRequested)
    );

    let (zero, problems) = InstallSettings::read(&registry(&[("EnablePpl", s("0"))])).unwrap();
    assert_eq!(zero.enable_ppl, PplRequest::Off);
    assert!(problems.is_empty(), "{problems:?}");

    let (one, problems) = InstallSettings::read(&registry(&[("EnablePpl", s("1"))])).unwrap();
    assert_eq!(one.enable_ppl, PplRequest::On);
    assert!(problems.is_empty(), "{problems:?}");
    // Only a `ppl` build honours the request.
    assert_eq!(
        ppl::decide(one.enable_ppl, ppl::BUILT_WITH_PPL).is_protected(),
        cfg!(feature = "ppl")
    );

    // Anything else is reported and never turns protection on.
    for bad in [s("yes"), s("2"), RegistryValue::Dword(1)] {
        let (bad, problems) = InstallSettings::read(&registry(&[("EnablePpl", bad)])).unwrap();
        assert_eq!(bad.enable_ppl, PplRequest::Off);
        assert_eq!(problems.len(), 1, "{problems:?}");
    }
}

#[test]
fn golden_image_template_does_not_enrol_until_cloned() {
    use crate::image::IdentityState;
    let b = Bootstrap {
        settings: InstallSettings {
            server_url: Some("https://palisade.example/".into()),
            golden_image: true,
            ..InstallSettings::default()
        },
        token_waiting: true,
    };
    assert_eq!(
        b.next_step_with_image(&IdentityState::SealedTemplate),
        NextStep::SealedTemplate
    );
    assert_eq!(
        b.next_step_with_image(&IdentityState::Unknown("no guid".into())),
        NextStep::SealedTemplate
    );
    assert_eq!(
        b.next_step_with_image(&IdentityState::FirstBootClone),
        NextStep::Enrol
    );
    assert_eq!(
        b.next_step_with_image(&IdentityState::Normal),
        NextStep::Enrol
    );
}

#[test]
fn signed_bootstrap_config_verifies_strips_secrets_and_activates_airgapped_policy() {
    use super::config_file::{BootstrapConfigError, SignedBootstrapConfig, import_signed_config};
    use palisade_policy::{
        bundle::{Body, Header, PolicyBundle, SourceRevisions, TargetScope},
        model::Mode as PolicyMode,
        test_util::PolicyBuilder,
    };
    use palisade_proto::{
        events::{TenantId, Timestamp, Uuid7},
        pki::{
            KeyPurpose, KeyStatus, SignatureAlgorithm, SignedTrustSet, Signer as _, SoftwareSigner,
            TrustSet, TrustedKey, Validity, spki_sha256,
        },
        policy_bundle::{envelope::Envelope, select::Load},
    };
    use std::sync::Arc;

    let now = Timestamp::from_unix_micros(1_795_478_400_000_000).unwrap();
    let validity = Validity::new(
        Timestamp::from_unix_micros(now.unix_micros() - 86_400 * 1_000_000).unwrap(),
        Timestamp::from_unix_micros(now.unix_micros() + 30 * 86_400 * 1_000_000).unwrap(),
    )
    .unwrap();
    let mut signer = SoftwareSigner::new();
    let root_kid = signer
        .generate(KeyPurpose::RootCa, SignatureAlgorithm::EcdsaP384Sha384)
        .unwrap();
    let policy_kid = signer
        .generate(KeyPurpose::PolicySigning, SignatureAlgorithm::Ed25519)
        .unwrap();
    let unlock_kid = signer
        .generate(KeyPurpose::UnlockToken, SignatureAlgorithm::Ed25519)
        .unwrap();
    let root_pub = signer.public_key(&root_kid).unwrap();
    let mut trust_set = TrustSet::new(
        1,
        now,
        &[
            SignatureAlgorithm::EcdsaP384Sha384,
            SignatureAlgorithm::Ed25519,
        ],
    )
    .unwrap();
    trust_set
        .add_trust_key(
            TrustedKey::new(
                root_pub.clone(),
                KeyPurpose::RootCa,
                SignatureAlgorithm::EcdsaP384Sha384,
                KeyStatus::Active,
                validity,
            )
            .unwrap(),
        )
        .unwrap();
    trust_set
        .add_policy_key(
            TrustedKey::new(
                signer.public_key(&policy_kid).unwrap(),
                KeyPurpose::PolicySigning,
                SignatureAlgorithm::Ed25519,
                KeyStatus::Active,
                validity,
            )
            .unwrap(),
        )
        .unwrap();
    trust_set
        .add_unlock_key(
            TrustedKey::new(
                signer.public_key(&unlock_kid).unwrap(),
                KeyPurpose::UnlockToken,
                SignatureAlgorithm::Ed25519,
                KeyStatus::Active,
                validity,
            )
            .unwrap(),
        )
        .unwrap();
    let signed_ts = SignedTrustSet::sign(&trust_set, &signer, &[root_kid])
        .unwrap()
        .encode();
    let root_der = root_pub.spki_der().to_vec();
    let ca_pin = spki_sha256(&root_der);

    let mut tb = [0x11u8; 16];
    tb[6] = 0x71;
    tb[8] = 0x81;
    let tenant = TenantId(Uuid7::from_bytes(tb).unwrap());
    let mut gb = [0x22u8; 16];
    gb[6] = 0x72;
    gb[8] = 0x82;
    let group = Uuid7::from_bytes(gb).unwrap();

    // Build a real signed policy bundle for this tenant + group.
    let doc = PolicyBuilder::new().mode(PolicyMode::Enforce).build();
    let header = Header::new(
        palisade_policy::bundle::Target {
            tenant: tenant.0,
            scope: TargetScope::Group(group),
        },
        1,
        now.unix_micros(),
    );
    let bundle = PolicyBundle::new(
        header,
        Body::new(doc, Vec::new(), SourceRevisions::default()).unwrap(),
    );
    let bundle_bytes = bundle.to_bytes().unwrap();
    let policy_env = Envelope::sign_bundle(&bundle_bytes, &signer, &[policy_kid])
        .unwrap()
        .encode();

    let dir = temp("signed-config");
    let install_root = dir.0.join("root");
    let data_dir = install_root.join("data");
    let staging = dir.0.join("stage");
    fs::create_dir_all(&install_root).unwrap();
    fs::create_dir_all(&staging).unwrap();
    let policy_file = staging.join("baseline.bundle");
    fs::write(&policy_file, &policy_env).unwrap();

    let payload_toml = format!(
        r#"
offline = true
telemetry_level = "minimal"
[log]
level = "debug"

[bootstrap]
ca_pin = "sha256/{ca_pin}"
tenant = "{}"
group = "{group}"
enroll_token = "tok-airgap-secret"
proxy = "http://proxy.local:8080"
proxy_user = "proxy-u"
proxy_pass = "proxy-p-secret"
policy_bundle = "baseline.bundle"
"#,
        tenant.0
    );
    let signed = SignedBootstrapConfig::sign(
        payload_toml,
        root_der.clone(),
        signed_ts.clone(),
        policy_kid,
        &signer,
    )
    .unwrap();
    let signed_toml = signed.to_toml().unwrap();
    let cfg_path = staging.join("agent.signed.toml");
    fs::write(&cfg_path, &signed_toml).unwrap();

    // Shared protector simulating machine-scope DPAPI across calls.
    #[derive(Debug)]
    struct SharedProt(Arc<MemoryProtector>);
    impl Protector for SharedProt {
        fn protect(&self, d: &[u8], p: &[u8]) -> io::Result<Vec<u8>> {
            self.0.protect(d, p)
        }
        fn unprotect(&self, d: &[u8], p: &[u8]) -> io::Result<Vec<u8>> {
            self.0.unprotect(d, p)
        }
    }
    let shared = Arc::new(MemoryProtector::new().unwrap());
    let make_prot =
        || -> io::Result<Box<dyn Protector>> { Ok(Box::new(SharedProt(Arc::clone(&shared)))) };

    // 1. Unsigned plain agent.toml is refused.
    let unsigned_path = staging.join("unsigned.toml");
    fs::write(&unsigned_path, "offline = true\n").unwrap();
    let mock_ok = descriptors(&install_root, Some(locked()), None);
    assert!(matches!(
        import_signed_config(
            &mock_ok,
            &make_prot,
            &install_root,
            &data_dir,
            &unsigned_path,
            Some(&ca_pin),
            now,
        ),
        Err(BootstrapConfigError::MalformedEnvelope(_))
    ));

    // 2. Tampered signed config is refused.
    let tampered_path = staging.join("tampered.toml");
    fs::write(&tampered_path, signed_toml.replace("minimal", "full")).unwrap();
    assert!(matches!(
        import_signed_config(
            &mock_ok,
            &make_prot,
            &install_root,
            &data_dir,
            &tampered_path,
            Some(&ca_pin),
            now,
        ),
        Err(BootstrapConfigError::BadSignature(_))
    ));

    // 3. Wrong CA pin is refused.
    let wrong_pin: palisade_proto::events::Sha256Hex = "0".repeat(64).parse().unwrap();
    assert!(matches!(
        import_signed_config(
            &mock_ok,
            &make_prot,
            &install_root,
            &data_dir,
            &cfg_path,
            Some(&wrong_pin),
            now,
        ),
        Err(BootstrapConfigError::PinMismatch)
    ));

    // 4. Unprotected destination folder is refused.
    let mock_bad = descriptors(&install_root, Some(writable_by(well_known::USERS)), None);
    assert!(matches!(
        import_signed_config(
            &mock_bad,
            &make_prot,
            &install_root,
            &data_dir,
            &cfg_path,
            Some(&ca_pin),
            now,
        ),
        Err(BootstrapConfigError::UnprotectedDestination)
    ));

    // 5. Valid signed air-gapped config imports cleanly and activates policy!
    let report = import_signed_config(
        &mock_ok,
        &make_prot,
        &install_root,
        &data_dir,
        &cfg_path,
        Some(&ca_pin),
        now,
    )
    .unwrap();
    assert!(report.enroll_token_stashed);
    assert!(report.proxy_credentials_stashed);
    assert!(report.offline_trust_stored);
    assert!(matches!(
        report.policy_activated,
        Some(crate::policy_cache::Activated::Activated(meta)) if meta.version == 1
    ));

    // Persisted agent.toml parses strictly and contains ZERO secrets.
    let persisted = fs::read_to_string(&report.config_written).unwrap();
    assert!(!persisted.contains("tok-airgap-secret"));
    assert!(!persisted.contains("proxy-p-secret"));
    assert!(!persisted.contains("proxy-u"));
    let parsed_cfg = crate::config::AgentConfig::from_toml(&persisted).unwrap();
    assert!(parsed_cfg.offline);
    assert_eq!(parsed_cfg.telemetry_level, TelemetryLevel::Minimal);
    assert_eq!(parsed_cfg.log_level, LogLevel::Debug);

    // Secrets were stashed DPAPI-protected.
    assert_eq!(
        load_token(shared.as_ref(), &install_root)
            .unwrap()
            .unwrap()
            .expose(),
        "tok-airgap-secret"
    );
    let loaded_proxy = load_proxy_credentials(shared.as_ref(), &install_root)
        .unwrap()
        .unwrap();
    assert_eq!(loaded_proxy.username(), "proxy-u");
    assert_eq!(loaded_proxy.password(), "proxy-p-secret");

    // On subsequent service startup with NO enrolled identity, the policy cache
    // loads the verified offline policy version 1 directly from disk!
    let restarted = crate::admin::open_configured_policy_cache_with_protector(
        Some(&data_dir),
        now,
        &parsed_cfg,
        &make_prot,
    )
    .unwrap();
    let active = restarted.current();
    assert!(matches!(active.load(), Load::Active { bundle, .. } if bundle.version == 1));
}

#[test]
fn purge_data_dir_removes_files_and_does_not_traverse_symlinks() {
    let dir = temp("purge");
    let data_root = dir.0.join("Palisade");
    let outside = dir.0.join("outside");
    fs::create_dir_all(data_root.join("policy")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(data_root.join("agent.toml"), "offline = true\n").unwrap();
    fs::write(data_root.join("policy/active"), b"bundle").unwrap();
    fs::write(outside.join("precious.txt"), b"keep me").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, data_root.join("link-out")).unwrap();

    let report = purge_data_dir(&data_root).unwrap();
    assert_eq!(report.files_removed, 2);
    assert_eq!(report.dirs_removed, 1);
    #[cfg(unix)]
    assert_eq!(report.symlinks_skipped, 1);
    assert!(outside.join("precious.txt").exists());
    assert_eq!(fs::read_dir(&data_root).unwrap().count(), 0);
}
