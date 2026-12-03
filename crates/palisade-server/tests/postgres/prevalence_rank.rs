//! Independent ledger for the 10k-device, 100k-hash PostgreSQL fixture.
use super::*;
use palisade_proto::{
    comms::inventory::{BatchKind, InventoryBatch},
    events::{HostId, TenantId, Timestamp, Uuid7},
};
use palisade_server::enrol::{DeviceInventoryStore, PgDeviceInventory};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

const RANKING: &str = include_str!("../../src/enrol/file_metrics/ranking.sql");

pub(super) async fn seed_attribution(db: &Database, tenant: Uuid) {
    // The existing detail test supplies cohort zero (100 hashes).
    let mut tx = db.tenant_tx(&TenantScope::one(tenant)).await.unwrap();
    sqlx::query(
        "INSERT INTO palisade.application (tenant_id,id,name,source,confidence)
        SELECT $1, ('01900000-0000-7000-8000-' || lpad(to_hex(1000+k),12,'0'))::uuid,
               'App '||k, 'manual',100 FROM generate_series(1,999) k",
    )
    .bind(tenant)
    .execute(tx.conn())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO palisade.application_member (tenant_id,application_id,sha256,role,confidence)
        SELECT $1, ('01900000-0000-7000-8000-' || lpad(to_hex(1000+n%1000),12,'0'))::uuid,
               decode(lpad(to_hex(n),64,'0'),'hex'),'exe',100
        FROM generate_series(0,99999) n WHERE n%1000<>0",
    )
    .bind(tenant)
    .execute(tx.conn())
    .await
    .unwrap();
    sqlx::query("INSERT INTO palisade.file_identity (tenant_id,sha256,lib_version,content,first_stored_micros)
        SELECT $1,decode(lpad(to_hex(n),64,'0'),'hex'),'1.0.0',
            jsonb_build_object('schema','fileid.v1','library_version','1.0.0','content_sha256',lpad(to_hex(n),64,'0'),
                'signing_state', jsonb_build_object('status','computed','value',jsonb_build_object(
                    'state','trusted','signer',jsonb_build_object(
                        'leaf',jsonb_build_object('tbs_hash_sha256',lpad(to_hex(n%1000),64,'0')),
                        'pca',jsonb_build_object('tbs_hash_sha256',lpad(to_hex(n%100),64,'0')),
                        'product_name','Product '||(n%1000/100)))))::text,0
        FROM generate_series(0,99999) n WHERE n%1000<>0")
        .bind(tenant).execute(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
}

fn expected(dimension: &str, products: bool) -> Vec<Value> {
    let mut hosts = BTreeMap::<(String, Option<String>), BTreeSet<u32>>::new();
    for file in 0..100_000_u32 {
        let cohort = file % 1_000;
        let (key, product) = match dimension {
            "application" => (
                id(if cohort == 0 {
                    99
                } else {
                    1_000 + u128::from(cohort)
                })
                .to_string(),
                None,
            ),
            _ if cohort == 0 => ("ab".repeat(32), products.then(|| "Scale".into())),
            _ => (
                format!(
                    "{:064x}",
                    if dimension == "leaf" {
                        cohort
                    } else {
                        file % 100
                    }
                ),
                products.then(|| format!("Product {}", cohort / 100)),
            ),
        };
        let devices = hosts.entry((key, product)).or_default();
        for offset in 0..=file % 3 {
            devices.insert(1 + (file + offset) % 10_000);
        }
    }
    let mut counts: Vec<_> = hosts
        .into_iter()
        .map(|(key, devices)| (key, devices.len()))
        .collect();
    counts.sort_by(|(a, x), (b, y)| y.cmp(x).then(a.cmp(b)));
    counts
        .into_iter()
        .take(20)
        .map(|((key, product), count)| {
            let target = if dimension == "application" {
                json!({"by":"application","id":key})
            } else {
                let mut target = json!({"by":"publisher","certificate":dimension,"tbs_sha256":key});
                if let Some(product) = product {
                    target["product"] = json!(product);
                }
                target
            };
            json!({"target":target,"device_count_present":count})
        })
        .collect()
}

pub(super) async fn check(db: &Database, tenant: Uuid, group: Uuid) {
    for (dimension, products) in [
        ("application", false),
        ("leaf", false),
        ("pca", false),
        ("pca", true),
        ("leaf", true),
    ] {
        let expected = expected(dimension, products);
        for scope in [None, Some(group)] {
            let start = Instant::now();
            let mut tx = db.tenant_snapshot(&TenantScope::one(tenant)).await.unwrap();
            let rows: Vec<Value> = sqlx::query_scalar(RANKING)
                .bind(tenant)
                .bind(scope)
                .bind(dimension)
                .bind(products)
                .bind(20_i64)
                .fetch_all(tx.conn())
                .await
                .unwrap();
            tx.commit().await.unwrap();
            let elapsed = start.elapsed();
            eprintln!(
                "10k top 20 {dimension} products={products} group={scope:?} transaction: {elapsed:?}"
            );
            assert_eq!(rows, expected);
            assert!(
                elapsed < Duration::from_millis(200),
                "top 20 transaction: {elapsed:?}"
            );
        }
    }
    // Device 1 has no hash from cohort 7. One live delta takes that app
    // from 30 to 31 hosts, moving it ahead of every tied application.
    let uid = |v: Uuid| Uuid7::from_bytes(*v.as_bytes()).unwrap();
    let now = Timestamp::from_unix_micros(1_000_000).unwrap();
    let delta: InventoryBatch = serde_json::from_value(json!({
        "generation":1, "seq":2, "kind":BatchKind::Delta,
        "entries":[{"op":"present","path":"added","sha256":format!("{:064x}",7),"observed_at":now}]
    }))
    .unwrap();
    let inventory = PgDeviceInventory::new(db.clone());
    let start = Instant::now();
    inventory
        .apply_batch(TenantId(uid(tenant)), HostId(uid(id(1))), &delta, now)
        .await
        .unwrap();
    eprintln!(
        "10k fleet one live inventory delta including commit: {:?}",
        start.elapsed()
    );
    let mut tx = db.tenant_snapshot(&TenantScope::one(tenant)).await.unwrap();
    let first: Value = sqlx::query_scalar(RANKING)
        .bind(tenant)
        .bind(Some(group))
        .bind("application")
        .bind(false)
        .bind(1_i64)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(
        first,
        json!({"target":{"by":"application","id":id(1007).to_string()},"device_count_present":31})
    );
    tx.commit().await.unwrap();
}
