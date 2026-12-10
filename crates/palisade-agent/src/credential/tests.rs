//! Credential protection and lure tests (#181). Backends are in-memory
//! doubles; nothing touches a real account or store.

use std::io;

use palisade_policy::credential::{
    CredentialGroup, CredentialGuard, CredentialLures, CredentialProtection, CredentialTargets,
    FileOp, HostScope, LureNames, LureResponse, PathEnv, ProcessIdentity, ProtectionMode,
};
use palisade_proto::events::{EventType, LogonType, Outcome, Timestamp};

use super::events::{event_type_for, finding_event, lure_event};
use super::lures::{
    DENIED_LOGON_RIGHTS, InMemoryLureBackend, LURE_DOMAIN, LURE_PASSWORD_LEN, LureDetector,
    LureKind, LureManager, SecurityLogon, generate_password, response_for, verifier, verify,
};
use super::{GroupCapability, HostFacts, capability_report};

const DAY: i64 = 86_400_000_000;

fn ts(micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_800_000_000_000_000 + micros).unwrap()
}

/// A deterministic stand-in for the OS random source.
fn counter_random() -> impl FnMut(&mut [u8]) -> io::Result<()> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    move |buf: &mut [u8]| {
        for b in buf.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = state.to_le_bytes()[0];
        }
        Ok(())
    }
}

fn lures_on() -> CredentialLures {
    CredentialLures {
        enabled: true,
        local_admin_lures: 2,
        browser_lures: true,
        ..CredentialLures::default()
    }
}

fn block_all() -> CredentialProtection {
    CredentialProtection {
        mode: ProtectionMode::Block,
        groups: CredentialGroup::ALL
            .iter()
            .map(|g| (*g, ProtectionMode::Block))
            .collect(),
        ..CredentialProtection::default()
    }
}

fn guard() -> CredentialGuard {
    CredentialGuard::new(
        block_all(),
        CredentialTargets::builtin(),
        PathEnv::default(),
    )
}

fn who(image: &str, line: Option<&str>) -> ProcessIdentity {
    ProcessIdentity {
        image_path: image.to_owned(),
        command_line: line.map(str::to_owned),
        user: Some("alice".to_owned()),
        ..ProcessIdentity::default()
    }
}

// ---------------------------------------------------------------------------
// Passwords and verifiers
// ---------------------------------------------------------------------------

#[test]
fn lure_passwords_are_long_varied_and_unique() {
    let mut random = counter_random();
    let a = generate_password(&mut random).unwrap();
    let b = generate_password(&mut random).unwrap();
    assert_eq!(a.len(), LURE_PASSWORD_LEN);
    assert_ne!(a.expose(), b.expose());
    let p = a.expose();
    assert!(p.iter().any(u8::is_ascii_uppercase));
    assert!(p.iter().any(u8::is_ascii_lowercase));
    assert!(p.iter().any(u8::is_ascii_digit));
    assert!(p.iter().any(|c| !c.is_ascii_alphanumeric()));
    assert!(p.iter().all(|c| c.is_ascii_graphic()));
}

#[test]
fn a_failing_random_source_fails_the_password() {
    let mut broken = |_: &mut [u8]| Err(io::Error::other("no entropy"));
    assert!(generate_password(&mut broken).is_err());
    // A source that only ever gives one byte cannot satisfy the classes.
    let mut stuck = |b: &mut [u8]| {
        b.fill(0);
        Ok(())
    };
    assert!(generate_password(&mut stuck).is_err());
}

#[test]
fn verifiers_are_salted_and_check_the_password() {
    let mut random = counter_random();
    let pw = generate_password(&mut random).unwrap();
    let v1 = verifier("lure-admin-1", "svc_backup", &pw, &mut random).unwrap();
    let v2 = verifier("lure-admin-1", "svc_backup", &pw, &mut random).unwrap();
    assert_ne!(v1.salt, v2.salt);
    assert_ne!(v1.sha256, v2.sha256);
    assert!(verify(&v1, pw.expose()));
    assert!(verify(&v2, pw.expose()));
    assert!(!verify(&v1, b"wrong"));
    // The verifier never contains the password.
    let json = serde_json::to_string(&v1).unwrap();
    assert!(!json.contains(std::str::from_utf8(pw.expose()).unwrap()));
}

// ---------------------------------------------------------------------------
// Lure lifecycle
// ---------------------------------------------------------------------------

#[test]
fn reconcile_creates_admin_lures_with_denied_logon_rights() {
    let mut m = LureManager::default();
    let mut b = InMemoryLureBackend::default();
    let mut random = counter_random();
    let r = m
        .reconcile(&lures_on(), &[], "host-1", ts(0), &mut b, &mut random)
        .unwrap();
    assert_eq!(
        r.created,
        ["lure-admin-1", "lure-admin-2", "lure-browser-1"]
    );
    assert_eq!(r.verifiers.len(), 3);
    let admins: Vec<_> = m
        .records
        .iter()
        .filter(|r| r.kind == LureKind::LocalAdmin)
        .collect();
    assert_eq!(admins.len(), 2);
    for a in admins {
        assert!(b.accounts.contains_key(&a.account));
        assert!(b.administrators.contains(&a.account));
        let rights = &b.rights[&a.account];
        for right in [
            "SeDenyInteractiveLogonRight",
            "SeDenyNetworkLogonRight",
            "SeDenyRemoteInteractiveLogonRight",
        ] {
            assert!(rights.iter().any(|r| r == right), "{right}");
        }
        assert_eq!(rights.len(), DENIED_LOGON_RIGHTS.len());
    }
}

#[test]
fn persisted_records_hold_no_secret() {
    let mut m = LureManager::default();
    let mut b = InMemoryLureBackend::default();
    let mut random = counter_random();
    let r = m
        .reconcile(&lures_on(), &[], "host-1", ts(0), &mut b, &mut random)
        .unwrap();
    let state = serde_json::to_string(&m).unwrap();
    for v in &r.verifiers {
        assert!(!state.contains(&v.sha256));
        assert!(!state.contains(&v.salt));
    }
    assert!(!state.to_ascii_lowercase().contains("password"));
    // The planted decoy file holds the decoy password, which matches only
    // the browser lure's own verifier.
    let (_, content) = b.planted.iter().next().unwrap();
    let decoy = content.lines().nth(1).unwrap().rsplit(',').next().unwrap();
    let browser_v = r
        .verifiers
        .iter()
        .find(|v| v.lure_id == "lure-browser-1")
        .unwrap();
    assert!(verify(browser_v, decoy.as_bytes()));
    assert!(
        r.verifiers
            .iter()
            .filter(|v| v.lure_id != "lure-browser-1")
            .all(|v| !verify(v, decoy.as_bytes()))
    );
}

#[test]
fn reconcile_is_idempotent() {
    let mut m = LureManager::default();
    let mut b = InMemoryLureBackend::default();
    let mut random = counter_random();
    m.reconcile(&lures_on(), &[], "h", ts(0), &mut b, &mut random)
        .unwrap();
    let before = m.clone();
    let r = m
        .reconcile(&lures_on(), &[], "h", ts(DAY), &mut b, &mut random)
        .unwrap();
    assert!(r.created.is_empty() && r.rotated.is_empty() && r.removed.is_empty());
    assert_eq!(m, before);
}

#[test]
fn passwords_rotate_monthly() {
    let mut m = LureManager::default();
    let mut b = InMemoryLureBackend::default();
    let mut random = counter_random();
    m.reconcile(&lures_on(), &[], "h", ts(0), &mut b, &mut random)
        .unwrap();
    let hashes = b.accounts.clone();
    let planted_before: Vec<String> = b.planted.values().cloned().collect();
    let r = m
        .reconcile(&lures_on(), &[], "h", ts(29 * DAY), &mut b, &mut random)
        .unwrap();
    assert!(r.rotated.is_empty());
    let r = m
        .reconcile(&lures_on(), &[], "h", ts(30 * DAY), &mut b, &mut random)
        .unwrap();
    assert_eq!(r.rotated.len(), 3);
    assert_eq!(r.verifiers.len(), 3);
    for (name, old) in &hashes {
        assert_ne!(&b.accounts[name], old, "{name}");
    }
    assert_eq!(b.planted.len(), 1);
    assert_ne!(
        b.planted.values().cloned().collect::<Vec<_>>(),
        planted_before
    );
    assert!(
        m.records
            .iter()
            .all(|r| r.rotated_at == ts(30 * DAY).unix_micros())
    );
}

#[test]
fn disabling_removes_every_lure_cleanly() {
    let mut m = LureManager::default();
    let mut b = InMemoryLureBackend::default();
    let mut random = counter_random();
    m.reconcile(&lures_on(), &[], "h", ts(0), &mut b, &mut random)
        .unwrap();
    let off = CredentialLures {
        enabled: false,
        ..lures_on()
    };
    let r = m
        .reconcile(&off, &[], "h", ts(1), &mut b, &mut random)
        .unwrap();
    assert_eq!(r.removed.len(), 3);
    assert!(m.records.is_empty());
    assert!(b.accounts.is_empty());
    assert!(b.administrators.is_empty());
    assert!(b.rights.is_empty());
    assert!(b.planted.is_empty());
}

#[test]
fn reducing_the_count_removes_the_extra_lures() {
    let mut m = LureManager::default();
    let mut b = InMemoryLureBackend::default();
    let mut random = counter_random();
    m.reconcile(&lures_on(), &[], "h", ts(0), &mut b, &mut random)
        .unwrap();
    let fewer = CredentialLures {
        local_admin_lures: 1,
        browser_lures: false,
        ..lures_on()
    };
    let r = m
        .reconcile(&fewer, &[], "h", ts(1), &mut b, &mut random)
        .unwrap();
    assert_eq!(r.removed, ["lure-admin-2", "lure-browser-1"]);
    assert_eq!(b.accounts.len(), 1);
}

#[test]
fn monitor_only_hosts_deploy_nothing_and_remove_what_they_had() {
    let mut m = LureManager::default();
    let mut b = InMemoryLureBackend::default();
    let mut random = counter_random();
    let config = CredentialLures {
        monitor_hosts: vec!["Domain Controllers".to_owned()],
        ..lures_on()
    };
    let r = m
        .reconcile(
            &config,
            &["domain controllers".to_owned()],
            "dc1",
            ts(0),
            &mut b,
            &mut random,
        )
        .unwrap();
    assert!(r.created.is_empty());
    assert!(b.accounts.is_empty());
    m.reconcile(&config, &[], "dc1", ts(0), &mut b, &mut random)
        .unwrap();
    assert!(!b.accounts.is_empty());
    m.reconcile(
        &config,
        &["Domain Controllers".to_owned()],
        "dc1",
        ts(1),
        &mut b,
        &mut random,
    )
    .unwrap();
    assert!(b.accounts.is_empty());
}

#[test]
fn names_avoid_existing_accounts_and_vary_by_host() {
    let config = CredentialLures {
        local_admin_lures: 1,
        browser_lures: false,
        lure_names: LureNames::List(vec!["alpha".to_owned(), "bravo".to_owned()]),
        ..lures_on()
    };
    let mut random = counter_random();
    // A real account already has one pool name.
    let mut b = InMemoryLureBackend::default();
    b.accounts.insert("ALPHA".to_owned(), String::new());
    let mut m = LureManager::default();
    m.reconcile(&config, &[], "x", ts(0), &mut b, &mut random)
        .unwrap();
    assert_eq!(m.records[0].account, "bravo");
    // With every pool name taken, the agent deploys fewer, not a clash.
    let mut b = InMemoryLureBackend::default();
    b.accounts.insert("alpha".to_owned(), String::new());
    b.accounts.insert("bravo".to_owned(), String::new());
    let mut m = LureManager::default();
    let r = m
        .reconcile(&config, &[], "x", ts(0), &mut b, &mut random)
        .unwrap();
    assert!(r.created.is_empty());
    // Different hosts pick different starting names from the built-in pool.
    let auto = CredentialLures {
        local_admin_lures: 1,
        browser_lures: false,
        ..lures_on()
    };
    let names: std::collections::BTreeSet<String> = (0..20)
        .map(|i| {
            let mut m = LureManager::default();
            let mut b = InMemoryLureBackend::default();
            m.reconcile(&auto, &[], &format!("host-{i}"), ts(0), &mut b, &mut random)
                .unwrap();
            m.records[0].account.clone()
        })
        .collect();
    assert!(names.len() > 3, "{names:?}");
}

#[test]
fn a_backend_failure_keeps_the_account_on_record_for_cleanup() {
    let mut m = LureManager::default();
    let mut b = InMemoryLureBackend {
        fail_on: Some("assign_rights"),
        ..InMemoryLureBackend::default()
    };
    let mut random = counter_random();
    assert!(
        m.reconcile(&lures_on(), &[], "h", ts(0), &mut b, &mut random)
            .is_err()
    );
    // The account was created, so it is recorded and the next reconcile
    // finishes or removes it.
    assert_eq!(m.records.len(), 1);
    let off = CredentialLures {
        enabled: false,
        ..lures_on()
    };
    m.reconcile(&off, &[], "h", ts(1), &mut b, &mut random)
        .unwrap();
    assert!(b.accounts.is_empty() && m.records.is_empty());
}

#[test]
fn a_failed_removal_keeps_every_record() {
    let mut m = LureManager::default();
    let mut b = InMemoryLureBackend::default();
    let mut random = counter_random();
    m.reconcile(&lures_on(), &[], "h", ts(0), &mut b, &mut random)
        .unwrap();
    b.fail_on = Some("delete_account");
    let off = CredentialLures {
        enabled: false,
        ..lures_on()
    };
    assert!(
        m.reconcile(&off, &[], "h", ts(1), &mut b, &mut random)
            .is_err()
    );
    assert_eq!(m.records.len(), 3);
    m.reconcile(&off, &[], "h", ts(2), &mut b, &mut random)
        .unwrap();
    assert!(m.records.is_empty());
}

#[test]
fn lures_are_excluded_from_privileged_account_reports() {
    let mut m = LureManager::default();
    let mut b = InMemoryLureBackend::default();
    let mut random = counter_random();
    m.reconcile(&lures_on(), &[], "h", ts(0), &mut b, &mut random)
        .unwrap();
    let lure = m.records[0].account.clone();
    let admins = vec![
        "Administrator".to_owned(),
        format!(r"HOST\{}", lure.to_uppercase()),
        "alice".to_owned(),
    ];
    assert_eq!(m.without_lures(&admins), ["Administrator", "alice"]);
}

#[test]
fn browser_lures_use_a_reserved_internal_hostname() {
    let mut m = LureManager::default();
    let mut b = InMemoryLureBackend::default();
    let mut random = counter_random();
    m.reconcile(&lures_on(), &[], "h", ts(0), &mut b, &mut random)
        .unwrap();
    let r = m
        .records
        .iter()
        .find(|r| r.kind == LureKind::Browser)
        .unwrap();
    let host = r.hostname.as_deref().unwrap();
    assert!(host.ends_with(&format!(".{LURE_DOMAIN}")), "{host}");
    assert!(b.planted.values().next().unwrap().contains(host));
}

// ---------------------------------------------------------------------------
// Detection (acceptance: a lure logon raises credential.lure.used)
// ---------------------------------------------------------------------------

fn deployed() -> LureManager {
    let mut m = LureManager::default();
    let mut b = InMemoryLureBackend::default();
    let mut random = counter_random();
    m.reconcile(&lures_on(), &[], "h", ts(0), &mut b, &mut random)
        .unwrap();
    m
}

#[test]
fn every_logon_event_with_a_lure_account_is_detected() {
    let m = deployed();
    let d = LureDetector::new(&m.records);
    let lure = &m.records[0];
    for (id, user) in [
        (4624, lure.account.clone()),
        (4625, lure.account.to_uppercase()),
        (4648, format!(r"WS-1\{}", lure.account)),
        (4768, lure.account.clone()),
        (4769, format!("{}@corp.example", lure.account)),
        (4776, lure.account.clone()),
    ] {
        let u = d
            .observe_logon(&SecurityLogon {
                event_id: id,
                target_user: user.clone(),
                logon_type: Some(3),
                ip_address: Some("192.0.2.40".to_owned()),
                workstation: Some("ATTACKER-PC".to_owned()),
                ..SecurityLogon::default()
            })
            .unwrap_or_else(|| panic!("{id} {user}"));
        assert_eq!(u.lure_id, lure.id);
        assert_eq!(u.source, format!("security_{id}"));
        assert_eq!(u.succeeded, id == 4624);
        assert_eq!(u.source_ip.as_deref(), Some("192.0.2.40"));
        assert_eq!(u.workstation.as_deref(), Some("ATTACKER-PC"));
        assert_eq!(u.logon_type, Some(LogonType::Network));
    }
}

#[test]
fn ordinary_logons_and_other_events_are_ignored() {
    let m = deployed();
    let d = LureDetector::new(&m.records);
    assert!(
        d.observe_logon(&SecurityLogon {
            event_id: 4624,
            target_user: "alice".to_owned(),
            ..SecurityLogon::default()
        })
        .is_none()
    );
    assert!(
        d.observe_logon(&SecurityLogon {
            event_id: 4720,
            target_user: m.records[0].account.clone(),
            ..SecurityLogon::default()
        })
        .is_none()
    );
    assert!(LureDetector::new(&[]).is_empty());
}

#[test]
fn a_lure_event_carries_source_ip_workstation_and_logon_type() {
    let m = deployed();
    let d = LureDetector::new(&m.records);
    let u = d
        .observe_logon(&SecurityLogon {
            event_id: 4625,
            target_user: m.records[0].account.clone(),
            target_domain: Some("WS-1".to_owned()),
            logon_type: Some(10),
            ip_address: Some("198.51.100.7".to_owned()),
            workstation: Some("JUMP-01".to_owned()),
            process_id: Some(0),
            process_name: Some("-".to_owned()),
        })
        .unwrap();
    let e = lure_event(&u, ts(5)).unwrap();
    assert_eq!(e.event_type, EventType::CredentialLureUsed);
    assert_eq!(e.outcome, Outcome::Failed);
    assert_eq!(e.severity.get(), 9);
    assert_eq!(e.validate(), Ok(()));
    let json = serde_json::to_value(&e).unwrap();
    assert_eq!(json["network"]["remote_ip"], "198.51.100.7");
    assert_eq!(json["identity"]["workstation"], "JUMP-01");
    assert_eq!(json["user"]["logon_type"], "remote_interactive");
    assert_eq!(json["labels"]["credential.lure"], m.records[0].id);
    // No local process: no process field set and nothing to kill.
    assert!(e.process.is_none());
}

#[test]
fn a_local_lure_use_can_kill_the_process_and_isolate() {
    let m = deployed();
    let d = LureDetector::new(&m.records);
    let u = d
        .observe_logon(&SecurityLogon {
            event_id: 4648,
            target_user: m.records[0].account.clone(),
            process_id: Some(4242),
            process_name: Some(r"C:\Users\alice\Downloads\runas2.exe".to_owned()),
            ip_address: Some("::1".to_owned()),
            ..SecurityLogon::default()
        })
        .unwrap();
    assert_eq!(u.source_ip, None);
    let e = lure_event(&u, ts(0)).unwrap();
    assert_eq!(e.validate(), Ok(()));
    assert_eq!(e.process.as_ref().unwrap().pid, Some(4242));
    let alert_only = response_for(&lures_on(), &u);
    assert_eq!(alert_only.kill_pid, None);
    assert!(!alert_only.isolate);
    let strict = CredentialLures {
        response: LureResponse {
            kill_process: true,
            isolate: true,
        },
        ..lures_on()
    };
    let act = response_for(&strict, &u);
    assert_eq!(act.kill_pid, Some(4242));
    assert!(act.isolate);
}

#[test]
fn a_lookup_of_the_decoy_hostname_is_detected() {
    let m = deployed();
    let d = LureDetector::new(&m.records);
    let host = m.records.iter().find_map(|r| r.hostname.clone()).unwrap();
    let u = d
        .observe_network(
            &format!("{}.", host.to_uppercase()),
            Some(77),
            Some(r"C:\t\s.exe"),
        )
        .unwrap();
    assert_eq!(u.kind, LureKind::Browser);
    let e = lure_event(&u, ts(0)).unwrap();
    assert_eq!(e.validate(), Ok(()));
    assert_eq!(
        serde_json::to_value(&e).unwrap()["network"]["remote_hostname"],
        host
    );
    assert!(
        d.observe_network("intranet.corp.internal", None, None)
            .is_none()
    );
}

#[test]
fn a_monitor_only_host_detects_lures_deployed_elsewhere() {
    // The server sends a DC agent the lure names of the tenant; the DC has
    // none of its own.
    let m = deployed();
    let dc = LureDetector::new(&m.records);
    let u = dc.observe_logon(&SecurityLogon {
        event_id: 4768,
        target_user: m.records[1].account.clone(),
        ip_address: Some("::ffff:192.0.2.9".to_owned()),
        ..SecurityLogon::default()
    });
    assert!(u.is_some());
}

// ---------------------------------------------------------------------------
// Finding events
// ---------------------------------------------------------------------------

#[test]
fn findings_become_valid_canonical_events() {
    let g = guard();
    let host = HostScope::default();
    let stealer = who(r"C:\Users\alice\Downloads\s.exe", None);
    let login =
        r"C:\Users\alice\AppData\Local\ExampleVendor\ExampleBrowser\User Data\Default\Login Data";
    let f = g.check_file(&stealer, login, &FileOp::Read, &host).unwrap();
    let e = finding_event(&f, &stealer, ts(0)).unwrap();
    assert_eq!(e.event_type, EventType::CredentialAccessDenied);
    assert_eq!(e.outcome, Outcome::Blocked);
    assert_eq!(e.validate(), Ok(()));
    let json = serde_json::to_value(&e).unwrap();
    assert_eq!(json["file"]["path"], login);
    assert_eq!(json["labels"]["credential.group"], "browser");
    assert_eq!(json["labels"]["credential.rule"], "browser.profile.logins");

    let dumper = who(r"C:\Tools\d.exe", None);
    let f = g
        .check_process_access(
            &dumper,
            r"C:\Windows\System32\lsass.exe",
            palisade_policy::credential::guard::PROCESS_VM_READ | 0x1000,
            &host,
        )
        .unwrap();
    let e = finding_event(&f, &dumper, ts(0)).unwrap();
    assert_eq!(e.event_type, EventType::CredentialLsassAccess);
    assert_eq!(e.validate(), Ok(()));
    assert_eq!(
        serde_json::to_value(&e).unwrap()["labels"]["credential.granted_access"],
        "0x00001000"
    );

    let reg = who(
        r"C:\Windows\System32\reg.exe",
        Some(r"reg save HKLM\SAM s.hiv"),
    );
    let f = g.check_command(&reg, &host).unwrap();
    let e = finding_event(&f, &reg, ts(0)).unwrap();
    assert_eq!(e.event_type, EventType::CredentialAccessDenied);
    assert_eq!(e.validate(), Ok(()));
    assert_eq!(
        serde_json::to_value(&e).unwrap()["process"]["cmdline"],
        r"reg save HKLM\SAM s.hiv"
    );

    let bcd = who(
        r"C:\Windows\System32\bcdedit.exe",
        Some("bcdedit /set testsigning on"),
    );
    let f = g.check_command(&bcd, &host).unwrap();
    let e = finding_event(&f, &bcd, ts(0)).unwrap();
    assert_eq!(e.event_type, EventType::BootTamperDenied);
    assert_eq!(e.validate(), Ok(()));

    let tool = who(r"C:\t.exe", None);
    let f = g
        .check_registry(
            &tool,
            r"HKLM\SECURITY\Policy\Secrets",
            None,
            &palisade_policy::credential::RegistryOp::Read,
            &host,
        )
        .unwrap();
    let e = finding_event(&f, &tool, ts(0)).unwrap();
    assert_eq!(e.validate(), Ok(()));
    assert_eq!(
        serde_json::to_value(&e).unwrap()["registry"]["key"],
        r"HKEY_LOCAL_MACHINE\SECURITY\Policy\Secrets"
    );
}

#[test]
fn detect_mode_findings_are_detected_events() {
    let g = CredentialGuard::new(
        CredentialProtection {
            mode: ProtectionMode::Detect,
            ..CredentialProtection::default()
        },
        CredentialTargets::builtin(),
        PathEnv::default(),
    );
    let s = who(r"C:\s.exe", None);
    let f = g
        .check_file(
            &s,
            r"C:\Users\alice\.kube\config",
            &FileOp::Read,
            &HostScope::default(),
        )
        .unwrap();
    assert_eq!(event_type_for(&f), EventType::CredentialAccessDetected);
    let e = finding_event(&f, &s, ts(0)).unwrap();
    assert_eq!(e.outcome, Outcome::Audited);
    assert_eq!(e.validate(), Ok(()));
}

// ---------------------------------------------------------------------------
// Capability report
// ---------------------------------------------------------------------------

#[test]
fn the_capability_report_reflects_the_driver_and_architecture() {
    let config = block_all();
    let with_driver = capability_report(
        &config,
        HostFacts {
            driver_connected: true,
            arm64: false,
        },
    );
    assert!(
        with_driver
            .iter()
            .all(|s| s.capability == GroupCapability::Available)
    );

    let arm = capability_report(
        &config,
        HostFacts {
            driver_connected: false,
            arm64: true,
        },
    );
    for s in &arm {
        let want = if s.group.needs_driver() {
            GroupCapability::Unavailable
        } else {
            GroupCapability::DetectOnly
        };
        assert_eq!(s.capability, want, "{}", s.group);
    }

    let off = capability_report(&CredentialProtection::default(), HostFacts::default());
    assert!(off.iter().all(|s| s.capability == GroupCapability::Off));
}
