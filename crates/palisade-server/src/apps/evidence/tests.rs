use serde_json::json;

use super::*;
use crate::apps::fixture::{Rec, device, event, sha};

#[test]
fn a_signed_program_gives_publisher_product_version_and_kind() {
    let r = Rec::pe(sha(1), "exe")
        .product("Example Org", "Example Suite", "1.2.3.4")
        .signed("Example Vendor", "Example Suite")
        .name("tool.exe");
    let f = FileFacts::from_content(&r.content());
    assert_eq!(f.sha256, Some(sha(1)));
    assert_eq!(f.kind, Some(FileKind::Exe));
    assert_eq!(f.signature, SignaturePresence::Signed);
    assert_eq!(f.publisher.as_deref(), Some("Example Vendor"));
    assert_eq!(f.signer_product.as_deref(), Some("Example Suite"));
    assert_eq!(f.signer_tbs.as_deref(), Some("ab".repeat(32).as_str()));
    assert_eq!(f.product_name.as_deref(), Some("Example Suite"));
    assert_eq!(f.company_name.as_deref(), Some("Example Org"));
    assert_eq!(f.file_version.as_deref(), Some("1.2.3.4"));
    assert_eq!(f.product_version.as_deref(), Some("1.2.3.4"));
    assert_eq!(f.file_name.as_deref(), Some("tool.exe"));
    assert_eq!(f.product(), Some("Example Suite"));
    assert!(!f.empty);
}

#[test]
fn an_untrusted_signer_is_no_publisher() {
    let r = Rec::pe(sha(1), "exe")
        .product("Example Org", "Example Suite", "1.0")
        .untrusted("Example Vendor");
    let f = FileFacts::from_content(&r.content());
    assert_eq!(f.signature, SignaturePresence::Signed);
    assert_eq!(f.publisher, None);
    assert_eq!(f.signer_tbs, None);
    // The product still comes from the version resource.
    assert_eq!(f.product(), Some("Example Suite"));
}

#[test]
fn signing_presence_requires_observed_evidence() {
    use SignaturePresence::{Signed, Unknown, Unsigned};
    let mut m = Rec::pe(sha(1), "exe").map().clone();
    assert_eq!(FileFacts::from_map(&m).signature, Unsigned);
    m.remove("signing_state");
    assert_eq!(FileFacts::from_map(&m).signature, Unknown);
    for status in [
        "unavailable",
        "not_requested",
        "not_applicable",
        "not_yet_supported",
    ] {
        m.insert(
            "signing_state".into(),
            json!({"status": status, "value": {"state": "unsigned"}}),
        );
        assert_eq!(FileFacts::from_map(&m).signature, Unknown);
    }
    for (value, expected) in [
        (json!(null), Unknown),
        (json!({"state": "future_state"}), Unknown),
        (json!({"state": "unverified"}), Unknown),
        (json!({"state": "invalid"}), Unknown),
        (json!({"state": "invalid", "embedded":"invalid"}), Signed),
        (
            json!({"state": "invalid", "embedded":"unsigned", "catalog":"not_listed"}),
            Unsigned,
        ),
        (
            json!({"state": "unverified", "embedded":"not_checked", "catalog":"listed_untrusted"}),
            Signed,
        ),
    ] {
        m.insert(
            "signing_state".into(),
            json!({"status": "computed", "value": value}),
        );
        assert_eq!(FileFacts::from_map(&m).signature, expected, "{value}");
    }
}

#[test]
fn signer_issue_requires_an_explicit_computed_verdict() {
    let mut m = Rec::pe(sha(1), "exe").map().clone();
    for state in [
        json!({"status":"computed","value":{"verification_error":"expired", "expired_now":true}}),
        json!({"status":"unavailable","value":{"signer_issue":"revoked_chain"}}),
        json!({"status":"computed","value":{"state":"unsigned","signer_issue":"revoked_chain"}}),
        json!({"status":"computed","value":{"state":"untrusted","signer_issue":"future_value"}}),
        json!({"status":"computed","value":{"state":"untrusted","signer_issue":{"revoked_chain":null}}}),
    ] {
        m.insert("signing_state".to_owned(), state);
        assert_eq!(FileFacts::from_map(&m).signer_issue, None);
    }
    let legacy = serde_json::to_value(FileFacts::default()).unwrap();
    assert!(legacy.get("signer_issue").is_none());
    assert_eq!(
        serde_json::from_value::<FileFacts>(legacy)
            .unwrap()
            .signer_issue,
        None
    );
}

#[test]
fn kinds_follow_the_classifier() {
    let k = |r: Rec| FileFacts::from_content(&r.content()).kind;
    assert_eq!(k(Rec::pe(sha(1), "dll")), Some(FileKind::Dll));
    assert_eq!(k(Rec::pe(sha(1), "ocx")), Some(FileKind::Dll));
    assert_eq!(k(Rec::pe(sha(1), "driver")), Some(FileKind::Driver));
    assert_eq!(k(Rec::pe(sha(1), "scr")), Some(FileKind::Exe));
    assert_eq!(k(Rec::kind(sha(1), "script")), Some(FileKind::Script));
    assert_eq!(k(Rec::kind(sha(1), "msi")), Some(FileKind::Installer));
    assert_eq!(k(Rec::kind(sha(1), "msix_bundle")), Some(FileKind::Package));
    assert_eq!(k(Rec::kind(sha(1), "text")), Some(FileKind::Other));
    // A kernel driver flag wins over the sub-kind.
    let mut r = Rec::pe(sha(1), "dll");
    r = r.version("x", "y");
    let mut m = r.map().clone();
    m["pe"]["value"]["is_kernel_driver"] = json!(true);
    assert_eq!(FileFacts::from_map(&m).kind, Some(FileKind::Driver));
}

#[test]
fn installer_and_package_identity_are_read() {
    let f = FileFacts::from_content(&Rec::kind(sha(1), "msi").msi("{AAAA}", "{BBBB}").content());
    assert_eq!(f.product_code.as_deref(), Some("{AAAA}"));
    assert_eq!(f.upgrade_code.as_deref(), Some("{BBBB}"));
    let f = FileFacts::from_content(&Rec::kind(sha(1), "msix").pfn("Example_abc", true).content());
    assert_eq!(f.pfn.as_deref(), Some("Example_abc"));
    assert!(f.framework_package);
}

#[test]
fn missing_or_malformed_members_are_no_facts() {
    let mut m = Rec::pe(sha(1), "exe").map().clone();
    m.insert(
        "signing_state".into(),
        json!({"status": "unavailable", "value": "x"}),
    );
    m.insert("kind".into(), json!("not an object"));
    m.insert("masquerade".into(), json!({"score": 400}));
    m.insert(
        "derived".into(),
        json!({"effective_file_name": {"value": "   "}}),
    );
    let f = FileFacts::from_map(&m);
    assert_eq!(f.publisher, None);
    assert_eq!(f.kind, None);
    assert_eq!(f.masquerade, 100, "clamped");
    assert_eq!(f.file_name, None, "blank text is no value");
    // A TBS hash that is not 64 hex digits is dropped.
    let mut m = Rec::pe(sha(1), "exe").signed("V", "P").map().clone();
    m["signing_state"]["value"]["signer"]["leaf"]["tbs_hash_sha256"] = json!("zz");
    assert_eq!(FileFacts::from_map(&m).signer_tbs, None);
    // No content hash: the computed flat hash is used, or none.
    let mut m = Rec::pe(sha(2), "exe").map().clone();
    m.remove("content_sha256");
    assert_eq!(FileFacts::from_map(&m).sha256, Some(sha(2)));
    m.remove("hashes");
    assert_eq!(FileFacts::from_map(&m).sha256, None);
}

#[test]
fn the_folder_is_the_path_without_the_file_lowercased() {
    let s = |p: Option<&str>| Sighting {
        device: device(1),
        path: p.map(str::to_owned),
        user_writable: None,
        fixed_volume: None,
        first_seen: None,
    };
    assert_eq!(
        s(Some(r"C:\Program Files\Example\App.exe"))
            .folder()
            .as_deref(),
        Some(r"c:\program files\example")
    );
    assert_eq!(s(Some("app.exe")).folder(), None);
    assert_eq!(s(None).folder(), None);
}

#[test]
fn decision_events_become_executions_and_sightings() {
    let program = event(
        "exec.decision",
        1,
        json!({
            "outcome": "blocked",
            "file": {
                "path": r"C:\Tools\a.exe",
                "hashes": {"sha256": sha(1).to_string()},
                "version_info": {"product_name": "Tool", "company": "Org", "file_version": "2.0"},
                "user_writable_location": true,
                "device_type": "fixed",
            },
            "process": {"parent": {"hashes": {"sha256": sha(9).to_string()}}},
            "user": {"sid": "S-1-5-21-1-2-3-1001"},
        }),
    );
    let (x, s) = Execution::from_event(&program).unwrap();
    assert_eq!(x.sha256, sha(1));
    assert!(!x.load);
    assert_eq!(x.host, Some(sha(9)), "a start's host is its parent");
    assert!(x.blocked);
    assert_eq!(x.user.as_deref(), Some("S-1-5-21-1-2-3-1001"));
    let s = s.unwrap();
    assert_eq!(s.user_writable, Some(true));
    assert_eq!(s.fixed_volume, Some(true));

    let load = event(
        "library.decision",
        1,
        json!({
            "action": "load",
            "file": {"hashes": {"sha256": sha(2).to_string()}},
            "process": {"hashes": {"sha256": sha(1).to_string()}},
        }),
    );
    let (x, _) = Execution::from_event(&load).unwrap();
    assert!(x.load);
    assert_eq!(x.host, Some(sha(1)), "a load's host is the process");

    let mut ev = Evidence::default();
    ev.add_event(&program);
    ev.add_event(&load);
    ev.add_event(&event(
        "agent.started",
        1,
        json!({"action": "start", "outcome": "info"}),
    ));
    assert_eq!(ev.executions.len(), 2, "other events are ignored");
    // A file seen only in an event is never trusted as signed.
    let f = &ev.files[&sha(1)];
    assert_eq!(f.publisher, None);
    assert_eq!(f.product_name.as_deref(), Some("Tool"));
    assert_eq!(f.kind, Some(FileKind::Exe));
    assert_eq!(ev.files[&sha(2)].kind, Some(FileKind::Dll));
    assert_eq!(ev.devices_of(&sha(1)).len(), 1);
}

#[test]
fn an_event_without_a_file_hash_records_nothing() {
    let e = event("exec.decision", 1, json!({"file": {"path": r"C:\a.exe"}}));
    assert!(Execution::from_event(&e).is_none());
}

#[test]
fn a_repository_identity_is_not_replaced_by_an_event() {
    let mut ev = Evidence::default();
    let r = Rec::pe(sha(1), "exe").signed("Vendor", "Suite");
    ev.add_identity(sha(1), &r.content());
    ev.add_event(&event(
        "exec.decision",
        1,
        json!({"file": {"hashes": {"sha256": sha(1).to_string()}}}),
    ));
    assert_eq!(ev.files[&sha(1)].publisher.as_deref(), Some("Vendor"));
    // A repeated sighting is kept once.
    let s = Sighting::from_observation(
        device(1),
        &palisade_proto::comms::repo::Observation::default(),
    );
    ev.add_sighting(sha(1), s.clone());
    ev.add_sighting(sha(1), s);
    assert_eq!(
        ev.sightings[&sha(1)].len(),
        2,
        "the event's and the repository's"
    );
}
