//! PostgreSQL persistence & RLS isolation tests for standard break-glass unlock
//! state (#222, migration `0044_unlock_store.sql`).
use super::*;
use palisade_proto::events::{HostId, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::daily_code::{DailyCode, UtcDay};
use palisade_proto::pki::secret_code::{Argon2Params, REDACTED_CODE, SCHEME_ARGON2ID};
use palisade_proto::pki::unlock::{Operation, Operations};
use palisade_proto::pki::{Clock, KeyPurpose, SignatureAlgorithm, Signer, SoftwareSigner};
use palisade_proto::secrets::envelope::{KekId, SoftwareKekProvider};
use palisade_server::unlock::{
    IssueOutcome, IssueTokenRequest, MemoryUnlockStore, TokenStatus, UnlockPolicy, UnlockService,
};
use std::sync::Arc;

#[derive(Debug)]
struct FixedClock(Timestamp);
impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

const FAST_ARGON2: Argon2Params = Argon2Params {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};

#[tokio::test]
async fn unlock_state_persists_across_restart_and_isolates_tenants() {
    let Some(f) = Fixture::new("unlock_store").await else {
        return;
    };
    f.migrate().await;
    let (a, b) = (id(10), id(11));
    seed(&f, id(1), a, id(12), "tenant-a").await;
    seed(&f, id(1), b, id(13), "tenant-b").await;

    let tenant_a = TenantId(a.to_string().parse().unwrap());
    let tenant_b = TenantId(b.to_string().parse().unwrap());
    let device_a = HostId(id(20).to_string().parse().unwrap());
    let group_a: Uuid7 = id(30).to_string().parse().unwrap();
    let admin_a: Uuid7 = id(40).to_string().parse().unwrap();
    let admin_b: Uuid7 = id(41).to_string().parse().unwrap();

    let db = Database::connect_runtime(&f.settings).unwrap();
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .generate(KeyPurpose::UnlockToken, SignatureAlgorithm::EcdsaP384Sha384)
        .unwrap();
    let signer = Arc::new(signer);
    let kek = Arc::new(
        SoftwareKekProvider::new(KekId::new("pg-unlock-kek-1").unwrap(), &[0x42u8; 32]).unwrap(),
    );
    let now = Timestamp::from_unix_micros(1_760_000_000_000_000).unwrap();
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FixedClock(now));
    let policy = UnlockPolicy {
        stop_code_argon2: FAST_ARGON2,
        ..UnlockPolicy::default()
    };

    let make_service = || {
        UnlockService::new(
            Arc::clone(&signer) as Arc<dyn Signer + Send + Sync>,
            kid,
            Arc::clone(&kek) as Arc<dyn palisade_proto::secrets::envelope::KekProvider>,
            Arc::new(MemoryUnlockStore::default()),
            Arc::clone(&clock),
            policy,
        )
        .with_database(db.clone(), true)
    };

    // Instance 1 writes all standard unlock state.
    let svc1 = make_service();
    let issued = match svc1
        .issue_token(IssueTokenRequest {
            tenant: tenant_a,
            device: device_a,
            issuer: admin_a,
            ops: Operations::new(&[Operation::Stop]).unwrap(),
            reason: "pg restart test".to_owned(),
            ticket: Some("CHG-222".to_owned()),
            lifetime_secs: Some(3600),
            single_use: true,
        })
        .await
        .unwrap()
    {
        IssueOutcome::Issued(t) => t,
        IssueOutcome::PendingApproval(_) => panic!("expected immediate issuance"),
    };
    let revoked_issued = match svc1
        .issue_token(IssueTokenRequest {
            tenant: tenant_a,
            device: device_a,
            issuer: admin_a,
            ops: Operations::new(&[Operation::Maintenance]).unwrap(),
            reason: "to revoke".to_owned(),
            ticket: None,
            lifetime_secs: Some(3600),
            single_use: true,
        })
        .await
        .unwrap()
    {
        IssueOutcome::Issued(t) => t,
        IssueOutcome::PendingApproval(_) => panic!("expected immediate issuance"),
    };
    svc1.revoke_token(
        tenant_a,
        revoked_issued.record.id,
        admin_a,
        Some("no longer needed".to_owned()),
    )
    .await
    .unwrap();
    svc1.set_group_stop_code(tenant_a, group_a, admin_a, "PgGroupStop#42")
        .await
        .unwrap();
    let daily_secret = svc1
        .enroll_device_daily_secret(tenant_a, device_a, admin_a)
        .await
        .unwrap();
    let reset_id = svc1
        .request_cli_lockout_reset(tenant_a, device_a, admin_a, "locked out".to_owned())
        .await
        .unwrap();
    let release = svc1
        .issue_release_command(
            tenant_a,
            device_a,
            admin_a,
            "retiring".to_owned(),
            Some(3600),
        )
        .await
        .unwrap();
    drop(svc1);

    // Instance 2 simulates a cold server restart with an empty in-memory store.
    let svc2 = make_service();

    // Tenant B sees nothing belonging to tenant A (RLS isolation).
    assert!(svc2.list_tokens(tenant_b, None).await.unwrap().is_empty());
    // Direct runtime-role queries without any application tenant_id filter prove
    // PostgreSQL FORCE ROW LEVEL SECURITY blocks cross-tenant reads independently.
    {
        let token_uuid = sqlx::types::Uuid::from_bytes(*issued.record.id.as_bytes());
        let tenant_b_uuid = sqlx::types::Uuid::from_bytes(*tenant_b.0.as_bytes());
        let tenant_a_uuid = sqlx::types::Uuid::from_bytes(*tenant_a.0.as_bytes());
        let mut tx_b = db
            .tenant_tx(&palisade_server::db::TenantScope::one(tenant_b_uuid))
            .await
            .unwrap();
        let count_b: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM palisade.unlock_token WHERE id = $1")
                .bind(token_uuid)
                .fetch_one(tx_b.conn())
                .await
                .unwrap();
        tx_b.commit().await.unwrap();
        assert_eq!(count_b, 0, "RLS must hide tenant A's token from tenant B");

        let mut tx_a = db
            .tenant_tx(&palisade_server::db::TenantScope::one(tenant_a_uuid))
            .await
            .unwrap();
        let count_a: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM palisade.unlock_token WHERE id = $1")
                .bind(token_uuid)
                .fetch_one(tx_a.conn())
                .await
                .unwrap();
        tx_a.commit().await.unwrap();
        assert_eq!(count_a, 1, "RLS must expose tenant A's token to tenant A");
    }
    // Production DB mode with stable_kek = false must refuse persisting sealed daily secrets.
    {
        let unstable = UnlockService::new(
            Arc::clone(&signer) as Arc<dyn Signer + Send + Sync>,
            kid,
            Arc::clone(&kek) as Arc<dyn palisade_proto::secrets::envelope::KekProvider>,
            Arc::new(MemoryUnlockStore::default()),
            Arc::clone(&clock),
            policy,
        )
        .with_database(db.clone(), false);
        assert!(
            unstable
                .enroll_device_daily_secret(tenant_a, device_a, admin_a)
                .await
                .is_err()
        );
    }
    assert!(
        svc2.group_stop_code_summary(tenant_b, group_a)
            .await
            .is_err()
    );
    assert!(
        svc2.pending_cli_lockout_reset(tenant_b, device_a)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        svc2.pending_release_command(tenant_b, device_a)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        svc2.usage_report(tenant_b)
            .await
            .unwrap()
            .audit_log
            .is_empty()
    );

    // Tenant A sees all persisted state after restart.
    let tokens = svc2.list_tokens(tenant_a, Some(device_a)).await.unwrap();
    assert_eq!(tokens.len(), 2);
    let pending_rev = svc2.pending_revocations(tenant_a, device_a).await.unwrap();
    assert_eq!(pending_rev, vec![revoked_issued.record.nonce]);
    let confirmed = svc2
        .confirm_revocations(tenant_a, device_a, &pending_rev)
        .await
        .unwrap();
    assert_eq!(confirmed, vec![revoked_issued.record.id]);
    assert!(
        svc2.pending_revocations(tenant_a, device_a)
            .await
            .unwrap()
            .is_empty()
    );

    let used = svc2
        .record_token_used(tenant_a, device_a, &issued.record.nonce)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(used.status, TokenStatus::Used);

    // Stop code verifies and returns hash metadata only (never plaintext).
    assert!(
        svc2.verify_group_stop_code(tenant_a, group_a, "PgGroupStop#42")
            .await
            .unwrap()
    );
    let detail = svc2
        .read_group_stop_code_metadata(tenant_a, group_a, admin_b)
        .await
        .unwrap();
    assert_eq!(detail.code, REDACTED_CODE);
    assert_eq!(detail.hash_metadata.algorithm, SCHEME_ARGON2ID);
    assert!(!format!("{detail:?}").contains("PgGroupStop#42"));

    // Daily code derived after restart matches the original enrolled secret.
    let stop_ops = Operations::new(&[Operation::Stop]).unwrap();
    let (day, code) = svc2
        .view_daily_code(
            tenant_a,
            device_a,
            admin_a,
            stop_ops,
            None,
            "post-restart recovery".to_owned(),
            None,
        )
        .await
        .unwrap();
    let expected = DailyCode::derive(&daily_secret, UtcDay::from_timestamp(now), stop_ops);
    assert_eq!(day, UtcDay::from_timestamp(now));
    assert_eq!(code.expose().as_str(), expected.to_text());

    // Pending lockout reset & release survive restart and clear on confirm.
    assert_eq!(
        svc2.pending_cli_lockout_reset(tenant_a, device_a)
            .await
            .unwrap(),
        Some(reset_id)
    );
    assert!(
        svc2.confirm_cli_lockout_reset(tenant_a, device_a, reset_id)
            .await
            .unwrap()
    );
    assert!(
        svc2.pending_cli_lockout_reset(tenant_a, device_a)
            .await
            .unwrap()
            .is_none()
    );

    assert_eq!(
        svc2.pending_release_command(tenant_a, device_a)
            .await
            .unwrap(),
        Some(release.command_bytes)
    );
    assert!(
        svc2.confirm_release_command(tenant_a, device_a, &release.nonce)
            .await
            .unwrap()
    );
    assert!(
        svc2.pending_release_command(tenant_a, device_a)
            .await
            .unwrap()
            .is_none()
    );

    let report = svc2.usage_report(tenant_a).await.unwrap();
    assert_eq!(report.used, 1);
    assert_eq!(report.revoked, 1);
    assert_eq!(report.stop_code_views, 1);
    assert_eq!(report.daily_code_views, 1);
    assert!(report.audit_log.len() >= 10);
}
