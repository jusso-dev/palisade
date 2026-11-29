use super::*;
use crate::apps::fixture::{Ev, Rec, ids, sha, uuid};
use crate::apps::grouping::group;
use crate::apps::{Evidence, regroup};

fn tenant(n: u32) -> TenantId {
    TenantId(uuid(0x7e00_0000 + n))
}

fn apps() -> Vec<Application> {
    let ev = Ev::default()
        .file(&Rec::pe(sha(1), "exe"), r"C:\Program Files\A\a.exe", &[1])
        .file(&Rec::pe(sha(2), "exe"), r"C:\Program Files\B\b.exe", &[1])
        .build();
    group(&ev, &[], &mut ids()).applications
}

#[tokio::test]
async fn the_memory_store_keeps_tenants_apart() {
    let store = MemoryApplications::default();
    let a = apps();
    store.save(tenant(1), &a, &[]).await.unwrap();
    assert_eq!(store.list(tenant(1)).await.unwrap(), a);
    assert!(store.list(tenant(2)).await.unwrap().is_empty());
    assert_eq!(
        store.get(tenant(1), a[0].id).await.unwrap().as_ref(),
        Some(&a[0])
    );
    assert_eq!(store.get(tenant(2), a[0].id).await.unwrap(), None);
    store.save(tenant(1), &[], &[a[0].id]).await.unwrap();
    assert_eq!(store.list(tenant(1)).await.unwrap(), [a[1].clone()]);
}

#[tokio::test]
async fn a_file_in_two_applications_is_refused_and_nothing_changes() {
    let store = MemoryApplications::default();
    let a = apps();
    store.save(tenant(1), &a, &[]).await.unwrap();
    let mut dup = a[1].clone();
    dup.members.push(a[0].members[0].clone());
    assert_eq!(
        store.save(tenant(1), &[dup.clone()], &[]).await,
        Err(StoreError::Conflict(sha(1)))
    );
    assert_eq!(store.list(tenant(1)).await.unwrap(), a);
    // Moving it in the same save is fine.
    let mut from = a[0].clone();
    from.members.clear();
    store.save(tenant(1), &[dup], &[from.id]).await.unwrap();
    // Another tenant may hold the same file.
    store.save(tenant(2), &a, &[]).await.unwrap();
}

#[tokio::test]
async fn regroup_saves_only_what_changed() {
    let store = MemoryApplications::default();
    let ev = Ev::default()
        .file(&Rec::pe(sha(1), "exe"), r"C:\Program Files\A\a.exe", &[1])
        .build();
    let mut next = ids();
    let g = regroup(&store, tenant(1), &ev, &mut next).await.unwrap();
    assert_eq!(g.applications.len(), 1);
    let saved = store.list(tenant(1)).await.unwrap();
    assert_eq!(saved, g.applications);
    // Again with no new evidence: same IDs, nothing new.
    let g2 = regroup(&store, tenant(1), &ev, &mut next).await.unwrap();
    assert_eq!(g2.applications, saved);
    // The files are gone: the application is removed.
    regroup(&store, tenant(1), &Evidence::default(), &mut next)
        .await
        .unwrap();
    assert!(store.list(tenant(1)).await.unwrap().is_empty());
}

#[test]
fn rows_with_bad_values_are_refused_not_guessed() {
    assert!(confidence(101).is_err());
    assert!(confidence(-1).is_err());
    assert_eq!(confidence(70), Ok(70));
    assert!(timestamp(Some(i64::MAX)).is_err());
    assert_eq!(timestamp(None), Ok(None));
    assert!(parse_hashes(vec!["nope".into()]).is_err());
    let bad = MemberRow {
        application_id: Uuid::nil(),
        sha256: vec![1, 2],
        role: "exe".into(),
        confidence: 1,
        version: None,
        pinned: false,
    };
    assert!(read_member(bad).is_err());
    let bad = MemberRow {
        application_id: Uuid::nil(),
        sha256: vec![0; 32],
        role: "boss".into(),
        confidence: 1,
        version: None,
        pinned: false,
    };
    assert!(read_member(bad).is_err());
    assert!(uuid7(Uuid::nil()).is_err());
    assert_eq!(
        StoreError::Conflict(sha(1)).to_string(),
        format!("file {} would be in two applications", sha(1))
    );
}

#[test]
fn roles_and_sources_round_trip_their_text() {
    for r in [
        Role::MainExe,
        Role::Exe,
        Role::Dll,
        Role::Driver,
        Role::Script,
        Role::Installer,
        Role::Uninstaller,
        Role::Updater,
        Role::Package,
    ] {
        assert_eq!(Role::parse(r.as_str()), Some(r));
    }
    for s in [
        Source::Heuristic,
        Source::Capture,
        Source::Catalogue,
        Source::Manual,
        Source::Learning,
    ] {
        assert_eq!(Source::parse(s.as_str()), Some(s));
    }
    assert_eq!(Role::parse("x"), None);
    assert_eq!(Source::parse("x"), None);
}
