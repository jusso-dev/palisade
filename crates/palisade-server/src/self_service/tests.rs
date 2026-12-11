//! Tests for the self-service catalogue (#145).

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::too_many_lines)]

use std::sync::{Arc, Barrier};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use palisade_proto::events::TenantId;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::licence::{Assignee, KeyVault, SeatLedger, SeatOutcome, redact_key};
use super::model::{
    Arch, CatalogueItem, DetectionRule, Icon, InstallSource, LicenceKeyInput, OsFamily,
    TrustMethod, Viewer, Visibility, check_https_url,
};
use super::sanitise::{sanitise_markdown, sanitise_svg};
use super::store::{
    BlockMatch, BlockRule, InstallDecision, InstallResult, LogKind, NO_LICENCES_MESSAGE,
    NewRequest, RequestStatus, SelfServiceStore, Settings, StoreError,
    render_alternatives_variable,
};
use crate::mgmt::MgmtState;
use crate::token::CreateTokenRequest;

const T: &str = "tenant-a";
const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn item(id: &str, category: &str) -> CatalogueItem {
    serde_json::from_value(json!({
        "id": id,
        "name": format!("{id} app"),
        "publisher_display": "Example Publisher",
        "version": "1.0.0",
        "short_description": "A useful application",
        "category": category,
        "install_source": {
            "kind": "url",
            "url": "https://downloads.example.test/app.msi",
            "file_name": "app.msi",
            "sha256": SHA_A,
        },
        "detection_rule": {
            "kind": "msi_product_code",
            "product_code": "{12345678-1234-1234-1234-123456789ABC}",
        },
        "trust_method": "both",
        "application_rule_ids": ["rule-1"],
        "visibility": { "user_groups": ["staff"] },
        "owner": "it-team",
        "review_by_date": "2027-06-30",
    }))
    .unwrap()
}

fn viewer(device: &str, user: &str) -> Viewer {
    Viewer {
        device_id: device.to_owned(),
        user_id: user.to_owned(),
        computer_groups: vec![],
        user_groups: vec!["staff".to_owned()],
        os: OsFamily::WindowsClient,
        arch: Arch::X64,
    }
}

fn cats() -> Vec<String> {
    Settings::default().categories
}

// ----- sanitisation --------------------------------------------------------

#[test]
fn svg_sanitiser_strips_scripts_handlers_and_foreign_objects() {
    let input = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" onload="alert(1)">
<script>alert(1)</script>
<foreignObject><body xmlns="http://www.w3.org/1999/xhtml"><img src="x" onerror="alert(2)"/></body></foreignObject>
<rect width="10" height="10" fill="url(#g)" onclick="steal()" style="background:url(javascript:alert(3))"/>
<a href="javascript:alert(4)"><circle r="2"/></a>
<use href="https://evil.test/sprite.svg#x"/>
<use href="#local"/>
<image href="data:image/svg+xml;base64,PHN2Zz4="/>
<path d="M0 0L10 10" fill="url(https://evil.test/x)"/>
</svg>"##;
    let out = sanitise_svg(input).unwrap();
    let lower = out.to_ascii_lowercase();
    for bad in [
        "script",
        "onload",
        "onclick",
        "onerror",
        "foreignobject",
        "javascript",
        "style",
        "evil.test",
        "data:",
        "<image",
        "<a ",
        "alert",
    ] {
        assert!(!lower.contains(bad), "'{bad}' survived: {out}");
    }
    assert!(out.contains(r#"viewBox="0 0 10 10""#));
    assert!(out.contains(r##"fill="url(#g)""##));
    assert!(out.contains(r##"<use href="#local"/>"##));
    assert!(out.contains("<rect"));
}

#[test]
fn svg_sanitiser_refuses_dtds_entities_and_non_svg_roots() {
    let xxe = br#"<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]><svg>&x;</svg>"#;
    assert!(sanitise_svg(xxe).is_err());
    assert!(sanitise_svg(b"<html><body/></html>").is_err());
    assert!(sanitise_svg(b"<svg><?php echo 1 ?></svg>").is_err());
    assert!(sanitise_svg(b"<svg><g></svg>").is_err());
    assert!(sanitise_svg(b"<svg/><svg/>").is_err());
    assert!(sanitise_svg(b"<svg><text>&unknown;</text></svg>").is_err());
    // Text with markup characters stays escaped.
    let out = sanitise_svg(b"<svg><text>&lt;script&gt;</text></svg>").unwrap();
    assert_eq!(out, "<svg><text>&lt;script&gt;</text></svg>");
}

#[test]
fn markdown_sanitiser_removes_raw_html_and_unsafe_links() {
    let input = "# Title\n\n<script>alert(1)</script>Hello <b onclick=\"x()\">bold</b> world\n\
        <img src=x onerror=alert(2)>\n<!-- hidden -->\n<STYLE>body{}</STYLE>\n\
        [ok](https://example.test/docs \"Docs\") [bad](javascript:alert(3)) \
        [worse](  JaVaScRiPt:alert(4)) [data](data:text/html,x) [mail](mailto:help@example.test) \
        [anchor](#setup)\n![img](http://insecure.test/x.png)\n\n[ref]: javascript:alert(5)\n\
        a < b and c > d\n<iframe src=\"https://evil.test\">inner</iframe>tail";
    let out = sanitise_markdown(input);
    let lower = out.to_ascii_lowercase();
    for bad in [
        "<script",
        "alert",
        "onclick",
        "onerror",
        "<img",
        "<b",
        "hidden",
        "<style",
        "body{}",
        "javascript",
        "data:",
        "insecure.test",
        "<iframe",
        "inner",
        "evil.test",
    ] {
        assert!(!lower.contains(bad), "'{bad}' survived: {out}");
    }
    assert!(out.contains("# Title"));
    assert!(out.contains("Hello bold world"));
    assert!(out.contains("[ok](https://example.test/docs \"Docs\")"));
    assert!(out.contains("[bad](#)"));
    assert!(out.contains("[mail](mailto:help@example.test)"));
    assert!(out.contains("[anchor](#setup)"));
    assert!(out.contains("a &lt; b and c &gt; d"));
    assert!(out.contains("tail"));
}

// ----- model ---------------------------------------------------------------

#[test]
fn valid_item_passes_and_defaults_apply() {
    let mut it = item("pdf", "Productivity");
    it.validate_and_sanitise(&cats()).unwrap();
    assert_eq!(it.install_window_secs, 30 * 60);
    assert!(it.enabled);
    assert!(!it.requires_approval);
}

#[test]
fn sha256_pin_is_mandatory_and_urls_are_https_only() {
    let mut it = item("pdf", "Productivity");
    it.install_source = InstallSource::Url {
        url: "https://downloads.example.test/app.msi".to_owned(),
        file_name: "app.msi".to_owned(),
        sha256: String::new(),
    };
    let e = it.validate_and_sanitise(&cats()).unwrap_err();
    assert_eq!(e.field, "install_source.sha256");

    let missing = serde_json::from_value::<InstallSource>(json!({
        "kind": "url", "url": "https://x.test/a.msi", "file_name": "a.msi"
    }));
    assert!(
        missing.is_err(),
        "a URL source without sha256 must not parse"
    );

    for url in [
        "http://downloads.example.test/app.msi",
        "ftp://downloads.example.test/app.msi",
        "https://user:pass@example.test/app.msi",
        "https:///app.msi",
        "https://example.test/a b.msi",
        "javascript:alert(1)",
    ] {
        assert!(check_https_url("u", url).is_err(), "{url}");
    }
    assert!(check_https_url("u", "HTTPS://Example.test/app.msi?x=1").is_ok());

    let mut pm = item("pm", "Utilities");
    pm.install_source = InstallSource::PackageManager {
        manifest_id: "Example.Tool".to_owned(),
        version: "2.0".to_owned(),
        sha256: "NOT-HEX".to_owned(),
    };
    assert!(pm.validate_and_sanitise(&cats()).is_err());
}

#[test]
fn field_limits_are_enforced() {
    let base = item("x", "Design");
    type Mutate = Box<dyn Fn(&mut CatalogueItem)>;
    let cases: Vec<(&str, Mutate)> = vec![
        (
            "short_description",
            Box::new(|i| i.short_description = "é".repeat(201)),
        ),
        (
            "screenshots",
            Box::new(|i| {
                i.screenshots = (0..6)
                    .map(|n| super::model::Screenshot {
                        url: format!("https://img.test/{n}.png"),
                        caption: String::new(),
                    })
                    .collect();
            }),
        ),
        ("category", Box::new(|i| i.category = "Games".to_owned())),
        (
            "icon",
            Box::new(|i| {
                i.icon = Some(Icon::Png {
                    data_base64: BASE64_STANDARD.encode(vec![0_u8; 300 * 1024]),
                });
            }),
        ),
        (
            "icon",
            Box::new(|i| {
                i.icon = Some(Icon::Png {
                    data_base64: BASE64_STANDARD.encode(b"GIF89a not a png"),
                });
            }),
        ),
        (
            "application_rule_ids",
            Box::new(|i| i.application_rule_ids.clear()),
        ),
        ("detection_rule", Box::new(|i| i.detection_rule = None)),
        (
            "detection_rule.key",
            Box::new(|i| {
                i.detection_rule = Some(DetectionRule::Registry {
                    key: "HKCU\\Software\\X".to_owned(),
                    value_name: None,
                    expected: None,
                });
            }),
        ),
        (
            "visibility",
            Box::new(|i| i.visibility = Visibility::default()),
        ),
        (
            "review_by_date",
            Box::new(|i| i.review_by_date = Some("next year".to_owned())),
        ),
        (
            "install_source.file_name",
            Box::new(|i| {
                i.install_source = InstallSource::Uploaded {
                    blob_id: "blob1".to_owned(),
                    file_name: "..\\evil.exe".to_owned(),
                    sha256: SHA_A.to_owned(),
                };
            }),
        ),
    ];
    for (field, mutate) in cases {
        let mut it = base.clone();
        mutate(&mut it);
        let e = it.validate_and_sanitise(&cats()).unwrap_err();
        assert_eq!(e.field, field, "{e}");
    }

    let mut ok_png = base.clone();
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&[0; 64]);
    ok_png.icon = Some(Icon::Png {
        data_base64: BASE64_STANDARD.encode(png),
    });
    ok_png.validate_and_sanitise(&cats()).unwrap();

    let mut svg = base;
    svg.icon = Some(Icon::Svg {
        markup: r#"<svg onload="x()"><script>x()</script><rect/></svg>"#.to_owned(),
    });
    svg.validate_and_sanitise(&cats()).unwrap();
    assert_eq!(
        svg.icon,
        Some(Icon::Svg {
            markup: "<svg><rect/></svg>".to_owned()
        })
    );
}

#[test]
fn existing_application_grants_rules_only() {
    let mut it = item("unlock", "Utilities");
    it.install_source = InstallSource::ExistingApplication {
        application_id: "app-42".to_owned(),
    };
    it.detection_rule = None;
    assert_eq!(
        it.validate_and_sanitise(&cats()).unwrap_err().field,
        "trust_method"
    );
    it.trust_method = TrustMethod::ApplicationRules;
    it.validate_and_sanitise(&cats()).unwrap();
}

#[test]
fn visibility_filters_groups_os_and_arch() {
    let vis = Visibility {
        everyone: false,
        computer_groups: vec!["lab".to_owned()],
        user_groups: vec!["designers".to_owned()],
        os: vec![OsFamily::WindowsClient],
        arch: vec![Arch::X64, Arch::Arm64],
    };
    let mut v = viewer("d1", "u1");
    assert!(!vis.admits(&v));
    v.user_groups = vec!["designers".to_owned()];
    assert!(vis.admits(&v));
    v.arch = Arch::X86;
    assert!(!vis.admits(&v));
    v.arch = Arch::Arm64;
    v.os = OsFamily::WindowsServer;
    assert!(!vis.admits(&v));
    v.os = OsFamily::WindowsClient;
    v.user_groups.clear();
    v.computer_groups = vec!["lab".to_owned()];
    assert!(vis.admits(&v));
}

// ----- store: blocklist, versions, alternatives ------------------------------

fn store_with_blocklist() -> SelfServiceStore {
    let s = SelfServiceStore::default();
    let mut settings = Settings {
        blocklist: vec![
            BlockRule {
                id: "blk-hash".to_owned(),
                matches: BlockMatch::Hash {
                    sha256: SHA_B.to_owned(),
                },
                reason: "known bad".to_owned(),
            },
            BlockRule {
                id: "blk-pub".to_owned(),
                matches: BlockMatch::Publisher {
                    publisher: "Bad Publisher".to_owned(),
                },
                reason: String::new(),
            },
        ],
        ..Settings::default()
    };
    settings.category_mappings.insert(
        "unapproved pdf reader".to_owned(),
        "Productivity".to_owned(),
    );
    s.set_settings(T, settings).unwrap();
    s
}

#[test]
fn publishing_refuses_items_that_hit_the_blocklist() {
    let s = store_with_blocklist();
    let mut by_hash = item("a", "Productivity");
    by_hash.files.push(super::model::PinnedFile {
        name: "helper.exe".to_owned(),
        sha256: SHA_B.to_owned(),
        publisher: None,
    });
    match s.publish(T, by_hash, "admin", 1).unwrap_err() {
        StoreError::Blocklisted {
            rule_id,
            file,
            explanation,
        } => {
            assert_eq!(rule_id, "blk-hash");
            assert_eq!(file, "helper.exe");
            assert!(explanation.contains("cannot override the blocklist"));
            assert!(explanation.contains("known bad"));
        }
        other => panic!("{other:?}"),
    }

    let mut installer = item("b", "Productivity");
    installer.install_source = InstallSource::Url {
        url: "https://x.test/b.msi".to_owned(),
        file_name: "b.msi".to_owned(),
        sha256: SHA_B.to_owned(),
    };
    assert!(matches!(
        s.publish(T, installer, "admin", 1),
        Err(StoreError::Blocklisted { .. })
    ));

    let mut by_pub = item("c", "Productivity");
    by_pub.files.push(super::model::PinnedFile {
        name: "c.exe".to_owned(),
        sha256: SHA_A.to_owned(),
        publisher: Some("bad publisher".to_owned()),
    });
    assert!(matches!(
        s.publish(T, by_pub, "admin", 1),
        Err(StoreError::Blocklisted { rule_id, .. }) if rule_id == "blk-pub"
    ));
    assert!(s.list(T).is_empty());
}

#[test]
fn versions_stay_installable_until_retired() {
    let s = SelfServiceStore::default();
    let v1 = item("tool", "Development");
    s.publish(T, v1.clone(), "admin", 1).unwrap();
    assert!(matches!(
        s.publish(T, v1.clone(), "admin", 2),
        Err(StoreError::Conflict(_))
    ));
    let mut v2 = v1;
    v2.version = "2.0.0".to_owned();
    v2.notify_installed_on_update = true;
    let who = viewer("dev-1", "alice");
    // Install 1.0.0 first so the update notifies the device.
    s.record_result(T, "tool", "1.0.0", &who, &InstallResult::Success, 1)
        .unwrap();
    let (_, notify) = s.publish(T, v2, "admin", 3).unwrap();
    assert_eq!(notify, vec!["dev-1".to_owned()]);

    let d = s
        .request_install(T, "tool", Some("1.0.0"), &who, 4)
        .unwrap();
    assert!(matches!(d, InstallDecision::Granted(ref g) if g.version == "1.0.0"));
    let latest = s.request_install(T, "tool", None, &who, 4).unwrap();
    assert!(matches!(latest, InstallDecision::Granted(ref g) if g.version == "2.0.0"));

    s.retire(T, "tool", "1.0.0", "admin", 5).unwrap();
    assert!(matches!(
        s.request_install(T, "tool", Some("1.0.0"), &who, 6),
        Err(StoreError::NotFound)
    ));
    assert_eq!(s.versions(T, "tool").unwrap().len(), 2);
}

#[test]
fn block_dialog_shows_up_to_three_visible_alternatives() {
    let s = store_with_blocklist();
    for id in ["pdf-1", "pdf-2", "pdf-3", "pdf-4"] {
        s.publish(T, item(id, "Productivity"), "admin", 1).unwrap();
    }
    let mut hidden = item("pdf-hidden", "Productivity");
    hidden.visibility.user_groups = vec!["finance".to_owned()];
    s.publish(T, hidden, "admin", 1).unwrap();
    s.publish(T, item("ide", "Development"), "admin", 1)
        .unwrap();
    s.set_enabled(T, "pdf-1", false, "admin", 2).unwrap();

    let who = viewer("d", "u");
    let alts = s.alternatives(T, Some("Productivity"), None, &who);
    let ids: Vec<&str> = alts.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, ["pdf-2", "pdf-3", "pdf-4"]);

    // Tenant mapping by blocked application name.
    let mapped = s.alternatives(T, None, Some("Unapproved PDF Reader"), &who);
    assert_eq!(mapped.len(), 3);
    assert!(mapped.iter().all(|a| a.category == "Productivity"));
    assert_eq!(
        render_alternatives_variable(&mapped),
        "Approved alternatives: pdf-2 app, pdf-3 app, pdf-4 app"
    );
    assert!(s.alternatives(T, None, Some("unknown"), &who).is_empty());
    assert_eq!(render_alternatives_variable(&[]), "");
    // Another tenant sees nothing.
    assert!(
        s.alternatives("tenant-b", Some("Productivity"), None, &who)
            .is_empty()
    );
}

#[test]
fn invisible_items_are_not_installable() {
    let s = SelfServiceStore::default();
    let mut it = item("secret", "Utilities");
    it.visibility.user_groups = vec!["admins".to_owned()];
    s.publish(T, it, "admin", 1).unwrap();
    let who = viewer("d", "u");
    assert!(s.visible_to(T, &who).is_empty());
    assert!(matches!(
        s.request_install(T, "secret", None, &who, 2),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn grants_are_scoped_never_blanket() {
    let s = SelfServiceStore::default();
    let mut it = item("scoped", "Utilities");
    it.trust_method = TrustMethod::InstallWindow;
    it.install_window_secs = 900;
    s.publish(T, it, "admin", 1).unwrap();
    let d = s
        .request_install(T, "scoped", None, &viewer("d", "u"), 2)
        .unwrap();
    let InstallDecision::Granted(g) = d else {
        panic!("{d:?}")
    };
    assert!(g.scope.process_tree_only);
    assert!(g.scope.application_rule_ids.is_empty());
    assert_eq!(g.scope.install_window_secs, Some(900));
    assert_eq!(g.sha256.as_deref(), Some(SHA_A));
}

#[test]
fn approval_items_create_catalogue_install_requests() {
    let s = SelfServiceStore::default();
    let mut it = item("gated", "Utilities");
    it.requires_approval = true;
    s.publish(T, it, "admin", 1).unwrap();
    let who = viewer("d", "u");
    assert_eq!(s.visible_to(T, &who)[0].action, "Request");
    let d = s.request_install(T, "gated", None, &who, 2).unwrap();
    let InstallDecision::ApprovalRequired { request_id } = d else {
        panic!("{d:?}")
    };
    let reqs = s.requests(T);
    assert_eq!(reqs[0].id, request_id);
    assert_eq!(reqs[0].kind, "catalogue_install");
    assert_eq!(reqs[0].item_id.as_deref(), Some("gated"));
}

#[test]
fn request_for_an_app_not_in_the_catalogue_can_be_published() {
    let s = SelfServiceStore::default();
    let r = s
        .submit_request(
            T,
            NewRequest {
                item_id: None,
                app_name: "Diagram <b>Tool</b>".to_owned(),
                url: Some("https://diagram.example.test".to_owned()),
                reason: "Architecture diagrams".to_owned(),
                business_justification: "Project X".to_owned(),
            },
            "bob",
            Some("dev-9"),
            10,
        )
        .unwrap();
    assert_eq!(r.item_id, None);
    assert_eq!(r.app_name, "Diagram Tool");
    assert_eq!(r.status, RequestStatus::Pending);
    assert!(
        s.submit_request(
            T,
            NewRequest {
                item_id: None,
                app_name: "x".to_owned(),
                url: Some("http://insecure.test".to_owned()),
                reason: String::new(),
                business_justification: String::new(),
            },
            "bob",
            None,
            10,
        )
        .is_err()
    );
    s.publish(T, item("diagram", "Design"), "admin", 11)
        .unwrap();
    let done = s
        .resolve_request(T, &r.id, true, Some("diagram".to_owned()), "admin", 12)
        .unwrap();
    assert_eq!(done.status, RequestStatus::Approved);
    assert_eq!(done.published_item_id.as_deref(), Some("diagram"));
    assert!(matches!(
        s.resolve_request(T, &r.id, false, None, "admin", 13),
        Err(StoreError::NotFound)
    ));
}

// ----- licences ------------------------------------------------------------

#[test]
fn two_simultaneous_installs_with_one_seat_produce_exactly_one_success() {
    for _ in 0..50 {
        let s = Arc::new(SelfServiceStore::default());
        let mut it = item("licensed", "Design");
        it.licence = Some(
            serde_json::from_value(json!({ "count": 1, "assignment": "per_device" })).unwrap(),
        );
        s.publish(T, it, "admin", 1).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let handles: Vec<_> = ["dev-1", "dev-2"]
            .into_iter()
            .map(|d| {
                let s = Arc::clone(&s);
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    s.request_install(T, "licensed", None, &viewer(d, d), 2)
                        .unwrap()
                })
            })
            .collect();
        let results: Vec<InstallDecision> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        let granted = results
            .iter()
            .filter(|d| matches!(d, InstallDecision::Granted(_)))
            .count();
        let refused: Vec<_> = results
            .iter()
            .filter_map(|d| match d {
                InstallDecision::NoLicences { message } => Some(message.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(granted, 1);
        assert_eq!(refused, vec![NO_LICENCES_MESSAGE.to_owned()]);
        assert_eq!(s.seat_report(T, "licensed").unwrap().available, Some(0));
    }
}

#[test]
fn second_user_sees_no_licences_and_can_request() {
    let s = SelfServiceStore::default();
    let mut it = item("seat", "Design");
    it.licence =
        Some(serde_json::from_value(json!({ "count": 1, "assignment": "per_user" })).unwrap());
    s.publish(T, it, "admin", 1).unwrap();
    let alice = viewer("d1", "alice");
    let bob = viewer("d2", "bob");
    assert!(matches!(
        s.request_install(T, "seat", None, &alice, 2).unwrap(),
        InstallDecision::Granted(ref g) if g.seat == SeatOutcome::Assigned
    ));
    // Alice on another device keeps her per-user seat.
    let alice2 = viewer("d3", "alice");
    assert!(matches!(
        s.request_install(T, "seat", None, &alice2, 3).unwrap(),
        InstallDecision::Granted(ref g) if g.seat == SeatOutcome::AlreadyHeld
    ));
    assert_eq!(s.visible_to(T, &bob)[0].action, NO_LICENCES_MESSAGE);
    assert!(!s.visible_to(T, &bob)[0].licence_available);
    assert!(matches!(
        s.request_install(T, "seat", None, &bob, 3).unwrap(),
        InstallDecision::NoLicences { .. }
    ));
    let r = s
        .submit_request(
            T,
            NewRequest {
                item_id: Some("seat".to_owned()),
                app_name: "seat app".to_owned(),
                url: None,
                reason: "need a licence".to_owned(),
                business_justification: String::new(),
            },
            "bob",
            Some("d2"),
            4,
        )
        .unwrap();
    assert_eq!(r.kind, "catalogue_install");

    // Uninstall frees the seat for Bob.
    s.record_uninstall(T, "seat", &alice, 5).unwrap();
    assert!(matches!(
        s.request_install(T, "seat", None, &bob, 6).unwrap(),
        InstallDecision::Granted(_)
    ));
    let report = s.seat_report(T, "seat").unwrap();
    assert_eq!(report.total, Some(1));
    assert_eq!(report.used, 1);
    assert_eq!(
        report.assignees[0].assignee,
        Assignee("user:bob".to_owned())
    );
}

#[test]
fn unused_seats_are_reclaimed_after_n_days() {
    let ledger = SeatLedger::default();
    ledger.configure("x", Some(2));
    let day = 86_400;
    let a = Assignee("device:a".to_owned());
    let b = Assignee("device:b".to_owned());
    assert_eq!(ledger.try_assign("x", &a, 0), SeatOutcome::Assigned);
    assert_eq!(ledger.try_assign("x", &b, 0), SeatOutcome::Assigned);
    ledger.touch("x", &b, 25 * day);
    let reclaimed = ledger.reclaim_unused("x", 30, 31 * day);
    assert_eq!(reclaimed, vec![a]);
    assert_eq!(ledger.report("x").used, 1);

    let s = SelfServiceStore::default();
    let mut it = item("rc", "Design");
    it.licence = Some(
        serde_json::from_value(json!({ "count": 5, "reclaim_after_days_unused": 10 })).unwrap(),
    );
    s.publish(T, it, "admin", 0).unwrap();
    s.request_install(T, "rc", None, &viewer("d1", "u1"), 0)
        .unwrap();
    s.request_install(T, "rc", None, &viewer("d2", "u2"), 0)
        .unwrap();
    s.record_execution(T, "rc", &viewer("d2", "u2"), 9 * day);
    let gone = s.reclaim(T, "rc", None, "admin", 11 * day).unwrap();
    assert_eq!(gone, vec![Assignee("device:d1".to_owned())]);
    assert!(
        s.logs(T, 0, 100)
            .iter()
            .any(|e| e.kind == LogKind::LicenceReclaim)
    );
}

#[test]
fn licence_keys_are_sealed_bound_and_redacted() {
    let vault = KeyVault::random().unwrap();
    let sealed = vault.seal(T, "item", "ABCD-EFGH-IJKL-MNOP").unwrap();
    assert!(!format!("{sealed:?}").contains("ABCD"));
    assert_eq!(
        vault.open(T, "item", &sealed).unwrap().as_str(),
        "ABCD-EFGH-IJKL-MNOP"
    );
    assert!(vault.open(T, "other", &sealed).is_err());
    assert!(vault.open("tenant-b", "item", &sealed).is_err());
    assert_eq!(redact_key("ABCD-EFGH-IJKL-MNOP"), "****MNOP");
    assert_eq!(redact_key("short"), "****");
    assert!(!format!("{:?}", LicenceKeyInput("secret-key".to_owned())).contains("secret"));

    let s = SelfServiceStore::default();
    let mut it = item("keyed", "Design");
    it.licence = Some(
        serde_json::from_value(json!({
            "count": 3,
            "key": "ABCD-EFGH-IJKL-MNOP",
            "show_key_after_install": true,
        }))
        .unwrap(),
    );
    let (pv, _) = s.publish(T, it, "admin", 1).unwrap();
    assert!(pv.item.licence.as_ref().unwrap().has_key);
    // The key never appears in a read, an export or a log.
    let listed = serde_json::to_string(&s.list(T)).unwrap();
    let exported = s.export(T).to_string();
    assert!(!listed.contains("ABCD"));
    assert!(!exported.contains("ABCD"));
    let who = viewer("d1", "u1");
    s.request_install(T, "keyed", None, &who, 2).unwrap();
    let shown = s
        .record_result(T, "keyed", "1.0.0", &who, &InstallResult::Success, 3)
        .unwrap();
    assert_eq!(shown.unwrap().as_str(), "ABCD-EFGH-IJKL-MNOP");
    assert_eq!(
        s.view_key(T, "keyed", "admin", 4).unwrap().as_str(),
        "ABCD-EFGH-IJKL-MNOP"
    );
    let logs = serde_json::to_string(&s.logs(T, 0, 100)).unwrap();
    assert!(!logs.contains("ABCD"));

    // A new version without a key keeps the sealed one.
    let mut v2 = item("keyed", "Design");
    v2.version = "2.0.0".to_owned();
    v2.licence = Some(serde_json::from_value(json!({ "count": 3, "has_key": true })).unwrap());
    s.publish(T, v2, "admin", 5).unwrap();
    assert_eq!(
        s.view_key(T, "keyed", "admin", 6).unwrap().as_str(),
        "ABCD-EFGH-IJKL-MNOP"
    );
}

#[test]
fn hash_mismatch_is_logged_as_tamper_and_releases_the_seat() {
    let s = SelfServiceStore::default();
    let mut it = item("t", "Utilities");
    it.licence = Some(serde_json::from_value(json!({ "count": 1 })).unwrap());
    s.publish(T, it, "admin", 1).unwrap();
    let who = viewer("d1", "u1");
    s.request_install(T, "t", None, &who, 2).unwrap();
    s.record_result(
        T,
        "t",
        "1.0.0",
        &who,
        &InstallResult::HashMismatch {
            actual_sha256: SHA_B.to_owned(),
        },
        3,
    )
    .unwrap();
    let logs = s.logs(T, 0, 100);
    let tamper = logs
        .iter()
        .find(|e| e.kind == LogKind::TamperAlert)
        .unwrap();
    assert!(tamper.detail.contains(SHA_A) && tamper.detail.contains(SHA_B));
    assert_eq!(tamper.device_id.as_deref(), Some("d1"));
    assert_eq!(s.seat_report(T, "t").unwrap().used, 0);
    let kinds: Vec<LogKind> = logs.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        [
            LogKind::Publish,
            LogKind::LicenceAssign,
            LogKind::InstallStart,
            LogKind::TamperAlert,
            LogKind::LicenceReclaim
        ]
    );
    assert_eq!(s.logs(T, 3, 100).len(), 2);
    assert_eq!(s.purge_logs_before(T, 3), 3);
}

#[test]
fn offline_entitlements_cover_only_allowed_items() {
    let s = SelfServiceStore::default();
    let mut offline = item("off", "Utilities");
    offline.offline_allowed = true;
    s.publish(T, offline, "admin", 1).unwrap();
    s.publish(T, item("online", "Utilities"), "admin", 1)
        .unwrap();
    let mut gated = item("gated", "Utilities");
    gated.offline_allowed = true;
    gated.requires_approval = true;
    s.publish(T, gated, "admin", 1).unwrap();
    let mut seated = item("seated", "Utilities");
    seated.offline_allowed = true;
    seated.licence = Some(serde_json::from_value(json!({ "count": 1 })).unwrap());
    s.publish(T, seated, "admin", 1).unwrap();

    let who = viewer("d1", "u1");
    let ids = |v: Vec<super::store::Entitlement>| -> Vec<String> {
        v.into_iter().map(|e| e.item_id).collect()
    };
    assert_eq!(ids(s.entitlements(T, &who, 3600, 100)), ["off"]);
    s.request_install(T, "seated", None, &who, 101).unwrap();
    let ents = s.entitlements(T, &who, 3600, 100);
    assert_eq!(ents[0].expires_at, 3700);
    assert_eq!(ids(ents), ["off", "seated"]);
}

#[test]
fn import_and_export_round_trip_atomically() {
    let src = SelfServiceStore::default();
    src.publish(T, item("one", "Productivity"), "admin", 1)
        .unwrap();
    src.publish(T, item("two", "Design"), "admin", 1).unwrap();
    let doc = src.export(T);
    assert_eq!(doc["format"], super::store::EXPORT_FORMAT);

    let dst = store_with_blocklist();
    assert_eq!(dst.import(T, &doc, "admin", 5).unwrap(), 2);
    assert_eq!(dst.list(T).len(), 2);
    // Importing again conflicts and publishes nothing.
    assert!(matches!(
        dst.import(T, &doc, "admin", 6),
        Err(StoreError::Conflict(_))
    ));
    assert_eq!(dst.list(T).len(), 2);

    // One blocklisted item refuses the whole import.
    let mut bad_doc = doc.clone();
    bad_doc["items"][0]["id"] = json!("three");
    bad_doc["items"][1]["id"] = json!("four");
    bad_doc["items"][1]["install_source"]["sha256"] = json!(SHA_B);
    assert!(matches!(
        dst.import(T, &bad_doc, "admin", 7),
        Err(StoreError::Blocklisted { .. })
    ));
    assert_eq!(dst.list(T).len(), 2);
    assert!(
        dst.import(T, &json!({"format": "other", "items": []}), "a", 8)
            .is_err()
    );
}

// ----- HTTP ----------------------------------------------------------------

fn app(state: &MgmtState) -> Router {
    use crate::config::{BindTarget, ListenerKind, ListenerSettings};
    let settings = ListenerSettings {
        kind: ListenerKind::Admin,
        bind: BindTarget::Ip([127, 0, 0, 1].into()),
        port: 8443,
        public_url: None,
        body_limit: 16 * 1024 * 1024,
        request_timeout: std::time::Duration::from_secs(30),
        max_connections: 16,
        client_ca_file: None,
    };
    crate::http::apply_stack(crate::mgmt::routes::router(state.clone()), &settings)
}

fn token(state: &MgmtState, scopes: &[&str]) -> String {
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                description: "self-service test".to_owned(),
                created_by: "tester".to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    format!("Bearer {}", issued.token.expose())
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    auth: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, auth);
    if body.is_some() {
        b = b.header(header::CONTENT_TYPE, "application/json");
    }
    let req = b
        .body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 4 * 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn http_publish_browse_install_and_logs() {
    let state = MgmtState::for_tests();
    let app = app(&state);
    let admin = token(
        &state,
        &[
            "catalogue.view",
            "catalogue.manage",
            "catalogue.view_logs",
            "catalogue.licence.view_key",
        ],
    );
    let user = token(&state, &["catalogue.install"]);

    let mut body = serde_json::to_value(item("pdf", "Productivity")).unwrap();
    body["licence"] = json!({ "count": 1, "key": "KEY-1234-5678-9999" });
    body["description"] = json!("<script>alert(1)</script>Read **PDFs**");
    let (st, v) = call(
        &app,
        "POST",
        "/api/v1/self-service/items",
        &admin,
        Some(body),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    assert_eq!(v["item"]["item"]["description"], "Read **PDFs**");
    assert!(!v.to_string().contains("KEY-1234"));

    // The end-user permission cannot publish.
    let (st, v) = call(
        &app,
        "POST",
        "/api/v1/self-service/items",
        &user,
        Some(serde_json::to_value(item("x", "Design")).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(v["missing_permission"], "catalogue.manage");

    let who = serde_json::to_value(viewer("dev-1", "alice")).unwrap();
    let (st, v) = call(
        &app,
        "POST",
        "/api/v1/self-service/browse",
        &user,
        Some(who.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["items"][0]["action"], "Install");

    let (st, v) = call(
        &app,
        "POST",
        "/api/v1/self-service/install",
        &user,
        Some(json!({ "item_id": "pdf", "viewer": who })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["outcome"], "granted");
    assert_eq!(v["scope"]["process_tree_only"], true);

    let bob = serde_json::to_value(viewer("dev-2", "bob")).unwrap();
    let (_, v) = call(
        &app,
        "POST",
        "/api/v1/self-service/install",
        &user,
        Some(json!({ "item_id": "pdf", "viewer": bob })),
    )
    .await;
    assert_eq!(v["outcome"], "no_licences");
    assert_eq!(v["message"], NO_LICENCES_MESSAGE);

    let (st, v) = call(
        &app,
        "POST",
        "/api/v1/self-service/install/result",
        &user,
        Some(json!({
            "item_id": "pdf", "version": "1.0.0", "viewer": who,
            "result": { "status": "hash_mismatch", "actual_sha256": SHA_B },
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["tamper_alert"], true);

    let (st, v) = call(
        &app,
        "POST",
        "/api/v1/self-service/alternatives",
        &user,
        Some(json!({ "viewer": bob, "category": "Productivity" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        v["catalogue.alternatives"],
        "Approved alternatives: pdf app"
    );

    let (st, v) = call(
        &app,
        "POST",
        "/api/v1/self-service/requests",
        &user,
        Some(json!({ "user_id": "bob", "app_name": "Diagram tool", "reason": "work" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    assert_eq!(v["kind"], "catalogue_install");
    assert_eq!(v["item_id"], Value::Null);

    let (st, v) = call(
        &app,
        "GET",
        "/api/v1/self-service/items/pdf/seats",
        &admin,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["used"], 0);

    let (st, v) = call(
        &app,
        "GET",
        "/api/v1/self-service/items/pdf/licence-key",
        &admin,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["key"], "KEY-1234-5678-9999");

    let (st, v) = call(&app, "GET", "/api/v1/self-service/logs", &admin, None).await;
    assert_eq!(st, StatusCode::OK);
    let kinds: Vec<&str> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"tamper_alert"));
    assert!(kinds.contains(&"licence_unavailable"));
    assert!(kinds.contains(&"licence_key_viewed"));
    assert!(!v.to_string().contains("KEY-1234"));

    let (st, v) = call(&app, "GET", "/api/v1/self-service/export", &admin, None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!v.to_string().contains("KEY-1234"));

    // Blocklist conflict is a 409 with an explanation.
    let mut settings = serde_json::to_value(Settings::default()).unwrap();
    settings["blocklist"] = json!([{ "id": "b1", "match": { "kind": "hash", "sha256": SHA_A } }]);
    let (st, _) = call(
        &app,
        "PUT",
        "/api/v1/self-service/settings",
        &admin,
        Some(settings),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, v) = call(
        &app,
        "POST",
        "/api/v1/self-service/items",
        &admin,
        Some(serde_json::to_value(item("blocked", "Design")).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert!(v["detail"].as_str().unwrap().contains("b1"));
}
