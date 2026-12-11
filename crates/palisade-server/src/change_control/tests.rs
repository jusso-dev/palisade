//! Server change-control tests (#183).

use palisade_policy::change_control::content_tracking::DetectedEncoding;
use palisade_policy::exceptions::{ActiveWindowInstance, WindowKind, WindowStatus};
use palisade_policy::model::Timestamp;
use sha2::{Digest as _, Sha256};

use super::diff::{CONTEXT, DiffLine};
use super::versions::{AuditAction, compress, decompress};
use super::*;

fn sha(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn upload(host: &str, path: &str, text: &str, at: i64) -> NewVersion {
    NewVersion {
        tenant: "t1".into(),
        host: host.into(),
        path: path.into(),
        sha256: sha(text),
        size: text.len() as u64,
        encoding: DetectedEncoding::Utf8,
        content: Some(text.into()),
        created_at: at,
    }
}

const P: &str = r"C:\APP\CONFIG.XML";

#[test]
fn acceptance_three_edits_diff_against_base() {
    let mut s = VersionStore::new(MemoryBlobs::default(), 200);
    let bodies = [
        "<config>\n  <a>1</a>\n  <b>1</b>\n</config>\n",
        "<config>\n  <a>2</a>\n  <b>1</b>\n</config>\n",
        "<config>\n  <a>2</a>\n  <b>3</b>\n  <c/>\n</config>\n",
    ];
    for (i, b) in (0_u32..).zip(bodies.iter()) {
        let (v, pruned) = s.add(upload("h1", P, b, i64::from(i))).unwrap();
        assert_eq!(v.version, i + 1);
        assert!(pruned.is_empty());
    }
    let vs = s.versions("t1", "h1", P);
    assert_eq!(vs.len(), 3);
    assert!(vs[0].is_base && !vs[1].is_base && !vs[2].is_base);
    let d = s.diff_base("t1", "h1", P, 3).unwrap();
    assert_eq!(d.syntax, SyntaxHint::Xml);
    assert_eq!((d.added, d.removed), (3, 2));
    assert_eq!(
        d.render(),
        format!(
            "--- h1:{P} v1\n+++ h1:{P} v3\n@@ -1,4 +1,5 @@\n <config>\n-  <a>1</a>\n-  <b>1</b>\n+  <a>2</a>\n+  <b>3</b>\n+  <c/>\n </config>\n"
        )
    );
    let d = s.diff_previous("t1", "h1", P, 2).unwrap();
    assert_eq!((d.added, d.removed), (1, 1));
    assert_eq!(
        s.diff_previous("t1", "h1", P, 1),
        Err(VersionError::NotFound)
    );
    assert_eq!(
        s.diff_previous("t1", "h1", P, 9),
        Err(VersionError::NotFound)
    );
    let d = s.diff_any("t1", "h1", P, 3, 1).unwrap();
    assert_eq!((d.added, d.removed), (2, 3));
    assert_eq!(s.diff_any("t1", "h1", P, 1, 9), Err(VersionError::NotFound));
    assert_eq!(s.diff_any("t1", "h1", P, 9, 1), Err(VersionError::NotFound));
    assert_eq!(s.diff_base("t1", "h1", P, 9), Err(VersionError::NotFound));
    assert_eq!(
        s.diff_base("t1", "nohost", P, 1),
        Err(VersionError::NotFound)
    );
}

#[test]
fn dedup_and_same_hash() {
    let mut s = VersionStore::new(MemoryBlobs::default(), 200);
    s.add(upload("h1", P, "same\n", 0)).unwrap();
    // An unchanged hash is not a new version.
    let (v, _) = s.add(upload("h1", P, "same\n", 1)).unwrap();
    assert_eq!(v.version, 1);
    // The same content on another host shares the blob.
    s.add(upload("h2", P, "same\n", 2)).unwrap();
    assert_eq!(s.blobs().len(), 1);
    assert!(!s.blobs().is_empty());
    // A wrong hash is refused.
    let mut bad = upload("h1", P, "x", 3);
    bad.sha256 = sha("y");
    assert_eq!(s.add(bad), Err(VersionError::HashMismatch));
    // Cross-host compare.
    s.add(upload("h2", P, "other\n", 4)).unwrap();
    let d = s.diff_hosts("t1", P, "h1", "h2").unwrap();
    assert_eq!((d.added, d.removed), (1, 1));
    assert!(d.old_label.starts_with("h1:"));
    assert_eq!(
        s.diff_hosts("t1", P, "h1", "h9"),
        Err(VersionError::NotFound)
    );
    assert_eq!(
        s.diff_hosts("t1", P, "h9", "h1"),
        Err(VersionError::NotFound)
    );
}

#[test]
fn pruning_promotes_next_oldest_to_base() {
    let mut s = VersionStore::new(MemoryBlobs::default(), 3);
    for i in 0..3 {
        s.add(upload("h1", P, &format!("v{i}\n"), i)).unwrap();
    }
    let (v4, pruned) = s.add(upload("h1", P, "v3\n", 3)).unwrap();
    assert_eq!(v4.version, 4);
    assert_eq!(pruned.len(), 1);
    assert_eq!(pruned[0].version, 1);
    assert!(pruned[0].is_base);
    let vs = s.versions("t1", "h1", P);
    assert_eq!(vs.iter().map(|v| v.version).collect::<Vec<_>>(), [2, 3, 4]);
    assert!(vs[0].is_base);
    assert_eq!(s.blobs().len(), 3);
    // Pruning a non-base version keeps the base.
    s.set_base("admin", true, "t1", "h1", P, 4, 10).unwrap();
    let (_, pruned) = s.add(upload("h1", P, "v4\n", 4)).unwrap();
    assert!(!pruned[0].is_base);
    assert!(
        s.versions("t1", "h1", P)
            .iter()
            .any(|v| v.is_base && v.version == 4)
    );
    // A blob still used elsewhere is kept on prune.
    let mut s = VersionStore::new(MemoryBlobs::default(), 2);
    s.add(upload("h2", P, "shared\n", 0)).unwrap();
    s.add(upload("h1", P, "shared\n", 0)).unwrap();
    s.add(upload("h1", P, "b\n", 1)).unwrap();
    s.add(upload("h1", P, "c\n", 2)).unwrap();
    assert!(s.content(&s.versions("t1", "h2", P)[0].clone()).is_ok());
    // The limit is at least 2.
    let mut s = VersionStore::new(MemoryBlobs::default(), 0);
    s.add(upload("h1", P, "a", 0)).unwrap();
    s.add(upload("h1", P, "b", 1)).unwrap();
    assert_eq!(s.versions("t1", "h1", P).len(), 2);
}

#[test]
fn binary_versions_have_no_content() {
    let mut s = VersionStore::new(MemoryBlobs::default(), 10);
    let bin = NewVersion {
        content: None,
        encoding: DetectedEncoding::Binary,
        sha256: "AB".repeat(32),
        ..upload("h1", r"C:\APP\A.BIN", "", 0)
    };
    let (v, _) = s.add(bin.clone()).unwrap();
    assert!(v.blob_ref.is_none());
    assert_eq!(v.sha256, "ab".repeat(32));
    assert_eq!(s.content(&v), Err(VersionError::NoContent));
    s.add(NewVersion {
        sha256: "cd".repeat(32),
        ..bin
    })
    .unwrap();
    assert_eq!(
        s.diff_previous("t1", "h1", r"C:\APP\A.BIN", 2),
        Err(VersionError::NoContent)
    );
    assert!(s.blobs().is_empty());
    // A missing blob reads as not found.
    let mut ghost = v;
    ghost.blob_ref = Some("mem:nothing".into());
    assert_eq!(s.content(&ghost), Err(VersionError::NotFound));
}

#[test]
fn set_base_and_delete_are_permissioned_and_audited() {
    let mut s = VersionStore::new(MemoryBlobs::default(), 10);
    for i in 0..4 {
        s.add(upload("h1", P, &format!("v{i}\n"), i)).unwrap();
    }
    assert_eq!(
        s.set_base("eve", false, "t1", "h1", P, 2, 0),
        Err(VersionError::Forbidden)
    );
    assert_eq!(
        s.set_base("admin", true, "t1", "h9", P, 2, 0),
        Err(VersionError::NotFound)
    );
    assert_eq!(
        s.set_base("admin", true, "t1", "h1", P, 9, 0),
        Err(VersionError::NotFound)
    );
    s.set_base("admin", true, "t1", "h1", P, 2, 5).unwrap();
    assert_eq!(
        s.versions("t1", "h1", P)
            .iter()
            .filter(|v| v.is_base)
            .map(|v| v.version)
            .collect::<Vec<_>>(),
        [2]
    );
    assert_eq!(s.audit[0].action, AuditAction::SetBase { version: 2 });
    assert_eq!(s.audit[0].actor, "admin");

    assert_eq!(
        s.delete_versions("eve", false, "t1", "h1", P, &[1], 0),
        Err(VersionError::Forbidden)
    );
    assert_eq!(
        s.delete_versions("admin", true, "t1", "h9", P, &[1], 0),
        Err(VersionError::NotFound)
    );
    assert_eq!(
        s.delete_versions("admin", true, "t1", "h1", P, &[9], 0),
        Err(VersionError::NotFound)
    );
    assert_eq!(
        s.delete_versions("admin", true, "t1", "h1", P, &[1, 2, 3, 4], 0),
        Err(VersionError::WouldRemoveAll)
    );
    let removed = s
        .delete_versions("admin", true, "t1", "h1", P, &[2, 1, 2], 6)
        .unwrap();
    assert_eq!(removed.len(), 2);
    let vs = s.versions("t1", "h1", P);
    assert_eq!(vs.iter().map(|v| v.version).collect::<Vec<_>>(), [3, 4]);
    assert!(vs[0].is_base);
    assert_eq!(
        s.audit[1].action,
        AuditAction::DeleteVersions {
            versions: vec![1, 2]
        }
    );
    assert_eq!(s.blobs().len(), 2);
    // Deleting a non-base version keeps the base; numbers are not reused.
    s.delete_versions("admin", true, "t1", "h1", P, &[4], 7)
        .unwrap();
    let (v, _) = s.add(upload("h1", P, "new\n", 8)).unwrap();
    assert_eq!(v.version, 5);
    assert!(s.versions("t1", "h1", P)[0].is_base);
    assert!(
        serde_json::to_string(&s.audit)
            .unwrap()
            .contains("delete_versions")
    );
}

#[test]
fn blobs_compress_and_bound() {
    let text = "line\n".repeat(1000);
    let c = compress(&text);
    assert!(c.len() < text.len());
    assert_eq!(decompress(&c).as_deref(), Some(text.as_str()));
    assert_eq!(decompress(b"not deflate"), None);
    let not_utf8 = miniz_oxide::deflate::compress_to_vec(&[0xff, 0xfe], 6);
    assert_eq!(decompress(&not_utf8), None);
    let mut m = MemoryBlobs::default();
    let r = m.put("abc", b"x");
    assert_eq!(r, "mem:abc");
    assert_eq!(m.put("abc", b"y"), r);
    assert_eq!(m.get(&r).as_deref(), Some(&b"x"[..]));
    assert_eq!(m.get("other:abc"), None);
    m.delete("other:abc");
    assert_eq!(m.len(), 1);
    m.delete(&r);
    assert!(m.is_empty());
}

// ------------------------------------------------------------------ diff

#[test]
fn diff_identical_and_crlf() {
    let d = unified("a", "x\r\ny\n", "b", "x\ny", "f.txt");
    assert!(d.hunks.is_empty());
    assert_eq!(d.render(), "--- a\n+++ b\n");
    assert_eq!(d.syntax, SyntaxHint::Plain);
}

#[test]
fn diff_from_and_to_empty() {
    let d = unified("a", "", "b", "x\ny\n", "f");
    assert_eq!(d.hunks.len(), 1);
    assert_eq!((d.hunks[0].old_start, d.hunks[0].old_len), (0, 0));
    assert_eq!((d.hunks[0].new_start, d.hunks[0].new_len), (1, 2));
    let d = unified("a", "x\ny\n", "b", "", "f");
    assert_eq!((d.hunks[0].new_start, d.hunks[0].new_len), (0, 0));
    assert_eq!(d.removed, 2);
}

#[test]
fn diff_separate_and_merged_hunks() {
    let old: Vec<String> = (0..40).map(|i| format!("l{i}")).collect();
    let mut new = old.clone();
    new[2] = "X".into();
    new[30] = "Y".into();
    let d = unified("a", &old.join("\n"), "b", &new.join("\n"), "f");
    assert_eq!(d.hunks.len(), 2);
    assert_eq!(d.hunks[0].old_start, 1);
    assert_eq!(d.hunks[1].old_start, 31 - CONTEXT);
    assert_eq!(d.hunks[1].lines.len(), 2 * CONTEXT + 2);
    // Changes close together share a hunk.
    let mut near = old.clone();
    near[10] = "A".into();
    near[16] = "B".into();
    let d = unified("a", &old.join("\n"), "b", &near.join("\n"), "f");
    assert_eq!(d.hunks.len(), 1);
    assert!(matches!(d.hunks[0].lines[0], DiffLine::Context(_)));
    // Insertions in the middle and a deletion.
    let d = unified("a", "a\nb\nc\nd\n", "b", "a\nx\nb\nd\n", "f");
    assert_eq!((d.added, d.removed), (1, 1));
    assert!(d.render().contains("+x\n") && d.render().contains("-c\n"));
    let json = serde_json::to_string(&d).unwrap();
    assert!(json.contains(r#""op":"added""#));
}

#[test]
fn diff_falls_back_beyond_edit_bound() {
    let old: String = (0..5000).map(|i| format!("a{i}\n")).collect();
    let new: String = (0..5000).map(|i| format!("b{i}\n")).collect();
    let d = unified("a", &old, "b", &new, "f");
    assert_eq!((d.added, d.removed), (5000, 5000));
    assert_eq!(d.hunks.len(), 1);
}

#[test]
fn syntax_hints() {
    for (path, content, want) in [
        ("a.ini", "", SyntaxHint::Ini),
        ("a.CONF", "", SyntaxHint::Ini),
        (r"C:\x\web.config", "", SyntaxHint::Xml),
        ("a.json", "", SyntaxHint::Json),
        ("a.yml", "", SyntaxHint::Yaml),
        ("noext", "\u{feff}<?xml version", SyntaxHint::Xml),
        ("noext", "<root/>", SyntaxHint::Xml),
        ("noext", "{\"a\": 1}", SyntaxHint::Json),
        ("noext", "[\"a\"]", SyntaxHint::Json),
        ("noext", "---\na: 1", SyntaxHint::Yaml),
        ("noext", "[section]\nk=v", SyntaxHint::Ini),
        ("a.txt", "hello", SyntaxHint::Plain),
    ] {
        assert_eq!(SyntaxHint::detect(path, content), want, "{path} {content}");
    }
}

// -------------------------------------------------------------- reconcile

fn window(ticket: Option<&str>) -> ActiveWindowInstance {
    ActiveWindowInstance {
        window_id: "w1".into(),
        kind: WindowKind::Update,
        not_before: Timestamp(100),
        not_after: Timestamp(200),
        duration_minutes: 1,
        condition: None,
        user_scope: None,
        learning_target: None,
        user_can_end: false,
        ticket_ref: ticket.map(str::to_owned),
        status: WindowStatus::Active,
        triggered_at: None,
        ended_at: None,
    }
}

fn change(at: i64) -> ObservedChange {
    ObservedChange {
        host: "h1".into(),
        path: r"C:\Program Files\App\app.exe".into(),
        at,
        user_sid: None,
        annotation: None,
    }
}

#[test]
fn reconciliation() {
    let ticket = ChangeTicket {
        reference: "CHG-9".into(),
        hosts: vec!["H1".into()],
        paths: vec![r"C:\Program Files\App".into()],
        opens_at: 300,
        closes_at: 400,
    };
    let r = reconcile(&change(150), &[window(Some("CHG-1"))], &[]);
    assert_eq!(
        r,
        Reconciliation::AuthorisedWindow {
            window_id: "w1".into(),
            ticket_ref: "CHG-1".into()
        }
    );
    assert!(r.is_reconciled());
    let r = reconcile(&change(150), &[window(None)], &[]);
    assert_eq!(
        r,
        Reconciliation::Unreconciled {
            reason: "window_missing_ticket"
        }
    );
    assert!(!r.is_reconciled());
    let r = reconcile(
        &change(350),
        &[window(Some("CHG-1"))],
        std::slice::from_ref(&ticket),
    );
    assert_eq!(
        r,
        Reconciliation::AuthorisedTicket {
            ticket_ref: "CHG-9".into()
        }
    );
    let other_host = ObservedChange {
        host: "h2".into(),
        ..change(350)
    };
    assert!(!reconcile(&other_host, &[], std::slice::from_ref(&ticket)).is_reconciled());
    let other_path = ObservedChange {
        path: r"C:\Windows\x".into(),
        ..change(350)
    };
    assert!(!reconcile(&other_path, &[], std::slice::from_ref(&ticket)).is_reconciled());
    let anywhere = ChangeTicket {
        hosts: vec![],
        paths: vec![],
        ..ticket.clone()
    };
    assert!(reconcile(&other_path, &[], &[anywhere]).is_reconciled());
    let r = reconcile(&change(500), &[], &[ticket]);
    assert_eq!(
        r,
        Reconciliation::Unreconciled {
            reason: "outside_change_window"
        }
    );
    let annotated = ObservedChange {
        annotation: Some(" INC-7 ".into()),
        ..change(500)
    };
    assert_eq!(
        reconcile(&annotated, &[], &[]),
        Reconciliation::Annotated {
            ticket_ref: "INC-7".into()
        }
    );
    let blank = ObservedChange {
        annotation: Some(" ".into()),
        ..change(500)
    };
    assert!(!reconcile(&blank, &[], &[]).is_reconciled());
    assert!(serde_json::to_string(&r).unwrap().contains("unreconciled"));
}
