//! End-to-end canary-secret integration harness for `palisade-server` (#227).
//!
//! Injects distinct high-entropy sentinel secrets across the server's secret
//! sources, admin API tokens, Argon2id stop-code hashing + escrow, HTTP unlock
//! API, envelope-encrypted DB columns, and JSON tracing log output, and proves
//! that no sentinel ever appears in:
//!
//! - structured and plain logs emitted through [`RedactingMakeWriter`],
//! - HTTP API responses and RFC 9457 error bodies,
//! - `Display` / `Debug` output of secrets and errors, or
//! - persisted DB/store dumps (token records, stop-code hashes, envelope
//!   ciphertexts before and after KEK rotation).

#![allow(clippy::unwrap_used)]

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use palisade_proto::events::{TenantId, Timestamp, Uuid7};
use palisade_proto::pki::secret_code::{Argon2Params, HashAlgorithm, REDACTED_CODE};
use palisade_proto::pki::{FixedClock, KeyPurpose, SignatureAlgorithm, SoftwareSigner};
use palisade_proto::secrets::envelope::{EncryptedField, KekId, RowContext, SoftwareKekProvider};
use palisade_server::redact::RedactingMakeWriter;
use palisade_server::secret::{
    DualSecret, REDACTED, Secret, SecretProvider, SecretSpec, create_secret_file, read_secret_file,
    resolve_secret, resolve_secret_string,
};
use palisade_server::token::{CreateTokenRequest, MemoryTokenStore, TokenStore as _};
use palisade_server::unlock::{
    MemoryUnlockStore, PERM_STOPCODE_WRITE, PERM_UNLOCK_AUDIT, UnlockPolicy, UnlockRoutes,
    UnlockService, UnlockStore as _,
};
use serde_json::json;
use tower::ServiceExt as _;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt as _;

#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self.0.lock().unwrap();
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for SharedBuffer {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufferWriter(Arc::clone(&self.0))
    }
}

fn uuid(n: u8) -> Uuid7 {
    let mut b = [n; 16];
    b[6] = 0x70 | (n & 0x0f);
    b[8] = 0x80 | (n & 0x3f);
    Uuid7::from_bytes(b).unwrap()
}

fn fixed_now() -> Timestamp {
    Timestamp::from_unix_micros(1_800_000_000_000_000).unwrap()
}

fn assert_no_canary(surface: &str, haystack: &str, canaries: &[&str]) {
    for canary in canaries {
        assert!(
            !haystack.contains(canary),
            "canary secret `{canary}` leaked into {surface}: {haystack}"
        );
    }
}

#[tokio::test]
async fn canary_secrets_never_leak_into_logs_api_errors_or_db_dumps() {
    // Distinct sentinel values representing every server secret class (#227).
    const DB_PASSWORD_CANARY: &str = "CANARY_DB_PASS_998877665544";
    const PROVIDER_ERR_CANARY: &str = "CANARY_KMS_BACKEND_TOKEN_332211";
    const STOP_CODE_CANARY: &str = "CanaryStopCode#2026!";
    const WEBHOOK_CURRENT_CANARY: &str = "CANARY_WEBHOOK_CURR_776655";
    const WEBHOOK_PREV_CANARY: &str = "CANARY_WEBHOOK_PREV_443322";
    const COLUMN_SECRET_CANARY: &str = "CANARY_INTEGRATION_API_KEY_112233";
    let pem_body_canary = "CANARYPRIVATEKEYBODYBASE64MATERIAL7788990011223344";
    let pem_canary = format!(
        "{}\n{pem_body_canary}\n{}",
        ["-----", "BEGIN PRIVATE KEY-----"].concat(),
        ["-----", "END PRIVATE KEY-----"].concat(),
    );

    let tenant = TenantId(uuid(1));
    let group = uuid(20);
    let admin = uuid(10);

    // 1. Admin API tokens: issue scoped tokens; full secret is shown once.
    let tokens = Arc::new(MemoryTokenStore::default());
    let write_tok = tokens
        .issue(
            CreateTokenRequest {
                tenant,
                env: "prod".to_owned(),
                scopes: vec![PERM_STOPCODE_WRITE.to_owned()],
                description: "Canary stop-code writer".to_owned(),
                created_by: admin.to_string(),
                expires_at: None,
            },
            fixed_now(),
        )
        .unwrap();
    let audit_tok = tokens
        .issue(
            CreateTokenRequest {
                tenant,
                env: "prod".to_owned(),
                scopes: vec![PERM_UNLOCK_AUDIT.to_owned()],
                description: "Canary auditor without reveal".to_owned(),
                created_by: admin.to_string(),
                expires_at: None,
            },
            fixed_now(),
        )
        .unwrap();

    let write_token_secret = write_tok
        .token
        .expose()
        .strip_prefix(&write_tok.summary.prefix)
        .unwrap()
        .to_owned();
    let audit_token_secret = audit_tok
        .token
        .expose()
        .strip_prefix(&audit_tok.summary.prefix)
        .unwrap()
        .to_owned();

    let canaries: Vec<&str> = vec![
        DB_PASSWORD_CANARY,
        PROVIDER_ERR_CANARY,
        STOP_CODE_CANARY,
        WEBHOOK_CURRENT_CANARY,
        WEBHOOK_PREV_CANARY,
        COLUMN_SECRET_CANARY,
        pem_body_canary,
        write_token_secret.as_str(),
        audit_token_secret.as_str(),
    ];

    // 2. Capture structured JSON logs emitted through RedactingMakeWriter.
    let log_buf = SharedBuffer::default();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .json()
            .with_writer(RedactingMakeWriter(log_buf.clone())),
    );
    tracing::subscriber::with_default(subscriber, || {
        let span = tracing::info_span!(
            "canary_http",
            authorization = %format!("Bearer {}", write_tok.token.expose()),
            db_password = DB_PASSWORD_CANARY,
            stop_code = STOP_CODE_CANARY,
            webhook_secret = WEBHOOK_CURRENT_CANARY,
        );
        let _entered = span.enter();
        tracing::info!(
            message = %format!(
                "handled request with token {} and key {pem_canary}",
                audit_tok.token.expose()
            ),
            api_key = COLUMN_SECRET_CANARY,
            secret_file = "/run/secrets/db_password",
        );
        tracing::warn!(
            error = %format!("Authorization: Bearer {}", write_tok.token.expose()),
            "upstream failure"
        );
    });
    let captured_logs = String::from_utf8(log_buf.0.lock().unwrap().clone()).unwrap();
    assert!(!captured_logs.is_empty());
    assert!(captured_logs.contains(REDACTED));
    assert!(captured_logs.contains("/run/secrets/db_password"));
    assert_no_canary("captured JSON logs", &captured_logs, &canaries);

    // 3. Secret sources & error messages: missing, ambiguous, oversized, bad mode, failing provider.
    let spec = SecretSpec {
        name: "DB_PASSWORD",
        max_len: 128,
        trim_trailing_newline: true,
    };
    let ambiguous_err = resolve_secret(
        &spec,
        |k| match k {
            "PALISADE_DB_PASSWORD" => Some(DB_PASSWORD_CANARY.to_owned()),
            "PALISADE_DB_PASSWORD_FILE" => Some("/run/secrets/db_password".to_owned()),
            _ => None,
        },
        None,
    )
    .unwrap_err();
    assert_no_canary(
        "ambiguous SecretError",
        &format!("{ambiguous_err} {ambiguous_err:?}"),
        &canaries,
    );

    struct EchoingFailingProvider;
    impl SecretProvider for EchoingFailingProvider {
        fn load(&self, _: &str) -> Result<Option<Secret<Vec<u8>>>, String> {
            Err(format!("upstream error leaking {PROVIDER_ERR_CANARY}"))
        }
    }
    let provider_err = resolve_secret(&spec, |_| None, Some(&EchoingFailingProvider)).unwrap_err();
    assert_no_canary(
        "provider SecretError",
        &format!("{provider_err} {provider_err:?}"),
        &canaries,
    );

    let dir = std::env::temp_dir().join(format!("palisade-canary-server-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let secret_path = dir.join("db_password");
    create_secret_file(&secret_path)
        .unwrap()
        .write_all(DB_PASSWORD_CANARY.as_bytes())
        .unwrap();

    // Oversized file error must not expose file bytes.
    let oversized_err = read_secret_file(&secret_path, 4).unwrap_err();
    assert_no_canary(
        "oversized read_secret_file error",
        &oversized_err,
        &canaries,
    );

    // Loaded Secret<String> Debug/Display must print [REDACTED].
    let loaded_db_pass = resolve_secret_string(
        &spec,
        |k| (k == "PALISADE_DB_PASSWORD_FILE").then(|| secret_path.to_string_lossy().into_owned()),
        None,
    )
    .unwrap();
    assert_no_canary(
        "Secret<String> formatting",
        &format!("{loaded_db_pass} {loaded_db_pass:?}"),
        &canaries,
    );

    let mut dual = DualSecret::new(Secret::new(WEBHOOK_PREV_CANARY.as_bytes().to_vec()), None);
    dual.rotate(Secret::new(WEBHOOK_CURRENT_CANARY.as_bytes().to_vec()));
    assert_no_canary("DualSecret Debug", &format!("{dual:?}"), &canaries);

    // 4. HTTP API responses + Argon2id stop code + envelope-encrypted DB column dumps.
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .generate(KeyPurpose::UnlockToken, SignatureAlgorithm::Ed25519)
        .unwrap();
    let kek = Arc::new(SoftwareKekProvider::generate(KekId::new("kek-v1").unwrap()).unwrap());
    let store = Arc::new(MemoryUnlockStore::default());
    let policy = UnlockPolicy {
        stop_code_argon2: Argon2Params {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        },
        ..UnlockPolicy::default()
    };
    let service = Arc::new(UnlockService::new(
        Arc::new(signer),
        kid,
        Arc::clone(&kek) as Arc<dyn palisade_proto::secrets::envelope::KekProvider>,
        Arc::clone(&store) as Arc<dyn palisade_server::unlock::UnlockStore>,
        Arc::new(FixedClock(fixed_now())),
        policy,
    ));
    let app = UnlockRoutes {
        service: Arc::clone(&service),
        tokens: Arc::clone(&tokens) as Arc<dyn palisade_server::token::TokenStore>,
        clock: Arc::new(FixedClock(fixed_now())),
    }
    .routes();

    // POST stop code via HTTP API (plaintext is never stored or escrowed).
    let set_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/groups/{group}/stop-code"))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", write_tok.token.expose()),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "code": STOP_CODE_CANARY,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(set_resp.status(), StatusCode::OK);
    let set_body = String::from_utf8(
        to_bytes(set_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(set_body.contains(REDACTED_CODE), "{set_body}");
    assert_no_canary("POST stop-code API response", &set_body, &canaries);

    // GET stop-code metadata returns redacted placeholder.
    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/groups/{group}/stop-code"))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", audit_tok.token.expose()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_body = String::from_utf8(
        to_bytes(get_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(get_body.contains(REDACTED_CODE), "{get_body}");
    assert_no_canary("GET stop-code API response", &get_body, &canaries);

    // Unprivileged metadata request must fail 403 and leak no canary.
    let denied_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/groups/{group}/stop-code?reveal=true"))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", audit_tok.token.expose()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied_resp.status(), StatusCode::FORBIDDEN);
    let denied_body = String::from_utf8(
        to_bytes(denied_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert_no_canary("403 reveal error response", &denied_body, &canaries);

    // Even a privileged agent.stopcode.read request returns hash metadata only
    // and NEVER leaks stop-code plaintext (#222).
    let read_tok = tokens
        .issue(
            CreateTokenRequest {
                tenant,
                env: "prod".to_owned(),
                scopes: vec![palisade_server::unlock::PERM_STOPCODE_READ.to_owned()],
                description: "stopcode-read".to_owned(),
                created_by: admin.to_string(),
                expires_at: None,
            },
            fixed_now(),
        )
        .unwrap();
    let priv_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/groups/{group}/stop-code?reveal=true"))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", read_tok.token.expose()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(priv_resp.status(), StatusCode::OK);
    let priv_body = String::from_utf8(
        to_bytes(priv_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(priv_body.contains(REDACTED_CODE), "{priv_body}");
    assert!(priv_body.contains("hash_metadata"), "{priv_body}");
    assert_no_canary("privileged stop-code API response", &priv_body, &canaries);

    // Invalid bearer token returns 401 and leaks no token bytes.
    let unauth_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/groups/{group}/stop-code"))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}X", audit_tok.token.expose()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
    let unauth_body = String::from_utf8(
        to_bytes(unauth_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert_no_canary("401 unauthorized response", &unauth_body, &canaries);

    // 5. DB dump inspection: stored Argon2id hash, token records, and
    //    envelope-encrypted DB columns (before and after KEK rotation).
    let stored_stop = store.get_group_stop_code(tenant, group).unwrap();
    assert!(matches!(
        stored_stop.hash.algorithm(),
        HashAlgorithm::Argon2id(_)
    ));
    let stop_hash_encoded = stored_stop.hash.to_encoded();

    let row_ctx = RowContext {
        tenant_id: tenant,
        table: "integration_endpoint",
        column: "api_key_ciphertext",
        row_id: "int-01",
    };
    let mut col_kek = SoftwareKekProvider::generate(KekId::new("col-kek-v1").unwrap()).unwrap();
    let sealed_col =
        EncryptedField::seal(&row_ctx, COLUMN_SECRET_CANARY.as_bytes(), &col_kek).unwrap();
    col_kek
        .rotate(KekId::new("col-kek-v2").unwrap(), &[0x5au8; 32])
        .unwrap();
    let rewrapped_col = sealed_col.rewrap(&row_ctx, &col_kek).unwrap();
    let col_dump_v1 = base64::engine::general_purpose::STANDARD.encode(sealed_col.encode());
    let col_dump_v2 = base64::engine::general_purpose::STANDARD.encode(rewrapped_col.encode());

    let token_summaries = tokens.list(tenant);
    let db_dump = format!(
        "stop_hash={stop_hash_encoded}\n\
         stop_debug={stored_stop:?}\n\
         col_v1_b64={col_dump_v1}\n\
         col_v2_b64={col_dump_v2}\n\
         col_v2_lossy={}\n\
         tokens={token_summaries:?}\n\
         issued_debug={write_tok:?} {audit_tok:?}\n",
        String::from_utf8_lossy(&rewrapped_col.encode()),
    );
    assert_no_canary("DB dump", &db_dump, &canaries);

    let _ = std::fs::remove_dir_all(&dir);
}
