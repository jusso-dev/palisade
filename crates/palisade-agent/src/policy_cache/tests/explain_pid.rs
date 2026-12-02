//! PID explanations use only fabricated process and token records here.
use super::*;
use crate::admin::explain_process::{explain_running, require_admin};
use palisade_core::{
    platform::{
        Elevation, GroupMembership, IntegrityLevel, PlatformError, ProcessInfo, ProcessKey,
        ProcessRecord, SessionKind, TokenInfo, UtcTime,
    },
    test_util::{MockIdentity, MockProcesses},
};
use palisade_policy::{
    model::{Field, Operator},
    test_util::{all, criterion},
};

const USER: &str = "S-1-5-21-1-2-3-1001";
const OTHER: &str = "S-1-5-21-1-2-3-1002";
const PID: u32 = 42;
const CREATED: i64 = T0 - 1_000_000;

fn token(sid: &str, groups: Vec<GroupMembership>) -> TokenInfo {
    TokenInfo {
        user_sid: sid.into(),
        groups,
        logon_id: None,
        session_id: 17,
        session_kind: SessionKind::RemoteDesktop,
        integrity: IntegrityLevel::Medium,
        elevation: Elevation::Default,
        elevated: false,
        app_container: Some(false),
    }
}

fn record(image: &Path) -> ProcessRecord {
    ProcessRecord {
        key: ProcessKey {
            pid: PID,
            created: UtcTime(CREATED),
        },
        parent_pid: None,
        machine: None,
        image_path: image.to_string_lossy().into_owned(),
        command_line: Some("fixture.exe --preview password=private-fixture".into()),
        cwd: None,
        is_packaged: None,
        package_full_name: None,
        protection: None,
    }
}

#[test]
fn explains_current_image_token_and_capture_with_signed_policy() {
    let dir = TempDir::new("explain-pid");
    let image = dir.path().join("process-image");
    let bytes = b"synthetic process image";
    fs::write(&image, bytes).unwrap();
    let hash = palisade_proto::comms::repo::content_sha256(bytes).to_string();
    let file = criterion(Field::HashSha256, Operator::Equals, &[&hash]);
    let block = RuleBuilder::deny(
        1,
        all(vec![
            file.clone(),
            criterion(Field::UserSid, Operator::Equals, &[USER]),
            criterion(
                Field::ProcessCommandLine,
                Operator::Contains,
                &["--preview"],
            ),
        ]),
    );
    let mut doc = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(2, file)))
        .rule_set(RuleSetBuilder::mandatory_blocklist(2).rule(block))
        .build();
    let (cache, _) = started(dir.path());
    let identities = &mut MockIdentity::new();
    let processes = MockProcesses::new();
    let process = record(&image);
    identities.set_token(process.key, token(USER, vec![]));
    processes.start(process);
    for (version, capture) in [(1, false), (2, true)] {
        doc.policy.settings.capture_command_line = capture;
        let bundle = bundle_for(TargetScope::Device(uuid(2)), version, doc.clone());
        cache
            .activate(&sign(&bundle.to_bytes().unwrap()), ts(T0))
            .unwrap();
        let active = cache.current();
        for (user, outcome) in [
            (None, if capture { "blocked" } else { "allowed" }),
            (Some(OTHER), "allowed"),
        ] {
            let override_sid = user.map(|u| u.parse().unwrap());
            let raw = explain_running(
                PID,
                &processes,
                identities,
                &active,
                override_sid.as_ref(),
                ts(T0),
                true,
            )
            .unwrap();
            assert!(!raw.contains("private-fixture"));
            let result: serde_json::Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(result["process"]["pid"], PID);
            assert_eq!(result["process"]["created_us"], CREATED);
            assert_eq!(result["sha256"], hash);
            assert_eq!(result["policy_version"], version);
            assert_eq!(result["trace"]["decision"]["outcome"], outcome);
        }
    }
}

#[test]
fn rejects_unauthorized_exited_and_reused_processes() {
    let dir = TempDir::new("explain-pid-race");
    let image = dir.path().join("fixture.exe");
    fs::write(&image, b"synthetic").unwrap();
    let (cache, _) = started(dir.path());
    let active = cache.current();
    let mut identities = MockIdentity::new();
    let process = record(&image);
    identities.set_token(process.key, token(USER, vec![]));
    let missing = MockProcesses::new();
    assert!(
        require_admin(Ok(false))
            .unwrap_err()
            .contains("Administrators")
    );
    assert!(
        require_admin(Err(std::io::Error::other("authorization unavailable")))
            .unwrap_err()
            .contains("cannot verify")
    );
    require_admin(Ok(true)).unwrap();
    assert!(
        explain_running(PID, &missing, &identities, &active, None, ts(T0), true)
            .unwrap_err()
            .contains("NotFound")
    );
    struct Changed(ProcessRecord);
    impl ProcessInfo for Changed {
        fn by_pid(&self, _: u32) -> palisade_core::platform::Result<ProcessRecord> {
            Ok(self.0.clone())
        }
        fn get(&self, key: ProcessKey) -> palisade_core::platform::Result<ProcessRecord> {
            assert_eq!(key, self.0.key);
            Err(PlatformError::not_found("the PID was reused"))
        }
    }
    let error = explain_running(
        PID,
        &Changed(process),
        &identities,
        &active,
        None,
        ts(T0),
        true,
    )
    .unwrap_err();
    assert!(error.contains("during explanation"));
}
