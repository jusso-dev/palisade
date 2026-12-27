use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use super::*;
use crate::notify::BoxFuture;
use crate::notify::channels::test_mock::{MOCK_MAIL_HOST, acceptor, ca_der};
use crate::notify::channels::webhook::tests::{MockTransport, message};
use crate::notify::channels::{HttpResponse, tls_client_config};
use crate::notify::egress::CheckedTarget;
use crate::notify::egress::tests::StaticResolver;
use crate::notify::test_support::MapSecrets;

/// How the mock relay behaves.
#[derive(Clone, Default)]
struct Relay {
    implicit_tls: bool,
    offer_starttls: bool,
    auth: &'static str,
    /// Reject XOAUTH2 with a 334 error challenge.
    reject_token: bool,
    /// Answer RCPT with this code instead of 250.
    rcpt_code: Option<u16>,
}

#[derive(Default)]
struct Log {
    lines: Vec<String>,
    data: String,
    tls_used: bool,
}

struct MockSmtp {
    relay: Relay,
    log: Arc<Mutex<Log>>,
}

impl Connector for MockSmtp {
    fn connect<'a>(&'a self, _t: &'a CheckedTarget) -> BoxFuture<'a, std::io::Result<Box<dyn Io>>> {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let relay = self.relay.clone();
        let log = Arc::clone(&self.log);
        tokio::spawn(async move {
            let server: Box<dyn Io> = if relay.implicit_tls {
                log.lock().unwrap().tls_used = true;
                Box::new(acceptor().accept(server).await.unwrap())
            } else {
                Box::new(server)
            };
            serve(server, relay, log).await;
        });
        Box::pin(async move { Ok(Box::new(client) as Box<dyn Io>) })
    }
}

async fn serve(io: Box<dyn Io>, relay: Relay, log: Arc<Mutex<Log>>) {
    let mut io = BufReader::new(io);
    let mut tls = relay.implicit_tls;
    io.get_mut().write_all(b"220 mock ESMTP\r\n").await.unwrap();
    loop {
        let mut line = String::new();
        if io.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let line = line.trim_end().to_owned();
        log.lock().unwrap().lines.push(line.clone());
        let upper = line.to_ascii_uppercase();
        let reply: String = if upper.starts_with("EHLO") {
            let mut r = String::from("250-mock\r\n");
            if relay.offer_starttls && !tls {
                r.push_str("250-STARTTLS\r\n");
            }
            if !relay.auth.is_empty() {
                r.push_str(&format!("250-AUTH {}\r\n", relay.auth));
            }
            r.push_str("250 8BITMIME\r\n");
            r
        } else if upper == "STARTTLS" {
            io.get_mut().write_all(b"220 go ahead\r\n").await.unwrap();
            let inner = io.into_inner();
            let stream = acceptor().accept(inner).await.unwrap();
            log.lock().unwrap().tls_used = true;
            tls = true;
            io = BufReader::new(Box::new(stream) as Box<dyn Io>);
            continue;
        } else if upper.starts_with("AUTH PLAIN ") {
            "235 ok\r\n".into()
        } else if upper == "AUTH LOGIN" {
            io.get_mut()
                .write_all(b"334 VXNlcm5hbWU6\r\n")
                .await
                .unwrap();
            let mut u = String::new();
            io.read_line(&mut u).await.unwrap();
            log.lock().unwrap().lines.push(u.trim_end().to_owned());
            io.get_mut()
                .write_all(b"334 UGFzc3dvcmQ6\r\n")
                .await
                .unwrap();
            let mut p = String::new();
            io.read_line(&mut p).await.unwrap();
            log.lock().unwrap().lines.push(p.trim_end().to_owned());
            "235 ok\r\n".into()
        } else if upper.starts_with("AUTH XOAUTH2 ") {
            if relay.reject_token {
                "334 eyJzdGF0dXMiOiI0MDEifQ==\r\n".into()
            } else {
                "235 ok\r\n".into()
            }
        } else if upper.is_empty() {
            "535 auth failed\r\n".into()
        } else if upper.starts_with("MAIL FROM:") {
            "250 ok\r\n".into()
        } else if upper.starts_with("RCPT TO:") {
            format!("{} rcpt\r\n", relay.rcpt_code.unwrap_or(250))
        } else if upper == "DATA" {
            io.get_mut().write_all(b"354 send\r\n").await.unwrap();
            let mut data = String::new();
            loop {
                let mut l = String::new();
                io.read_line(&mut l).await.unwrap();
                if l == ".\r\n" {
                    break;
                }
                data.push_str(&l);
            }
            log.lock().unwrap().data = data;
            "250 queued\r\n".into()
        } else if upper == "QUIT" {
            io.get_mut().write_all(b"221 bye\r\n").await.unwrap();
            return;
        } else {
            "500 what\r\n".into()
        };
        io.get_mut().write_all(reply.as_bytes()).await.unwrap();
    }
}

fn cfg(security: Security, auth: Auth) -> EmailConfig {
    EmailConfig {
        host: MOCK_MAIL_HOST.into(),
        port: 587,
        security,
        auth,
        from: "palisade@example.com".into(),
        reply_to: Some("helpdesk@example.com".into()),
        ehlo_name: "palisade.example.com".into(),
        allow_plaintext_lab: false,
    }
}

fn secrets() -> Arc<MapSecrets> {
    Arc::new(MapSecrets::with(&[
        ("smtp.pw", "hunter2"),
        ("oauth.secret", "client-secret"),
        ("oauth.refresh", "refresh-tok"),
    ]))
}

fn sender(relay: Relay, http: Arc<MockTransport>) -> (EmailSender, Arc<Mutex<Log>>) {
    let log = Arc::new(Mutex::new(Log::default()));
    let s = EmailSender::new(
        Arc::new(MockSmtp {
            relay,
            log: Arc::clone(&log),
        }),
        tls_client_config(false, &[ca_der()]).unwrap(),
        Arc::new(StaticResolver::with(&[
            (MOCK_MAIL_HOST, "93.184.216.35"),
            ("login.example.com", "93.184.216.36"),
        ])),
        EgressPolicy::default(),
        secrets(),
        http,
    );
    (s, log)
}

fn email(msg: &RenderedMessage) -> Email<'_> {
    Email {
        to: "alice@example.com",
        message: msg,
        message_id: "msg-1",
        now_secs: 1_767_225_600,
    }
}

fn decode_parts(data: &str) -> Vec<String> {
    data.split("Content-Transfer-Encoding: base64\r\n\r\n")
        .skip(1)
        .map(|part| {
            let b64: String = part.lines().take_while(|l| !l.starts_with("--")).collect();
            String::from_utf8(STANDARD.decode(b64).unwrap()).unwrap()
        })
        .collect()
}

#[tokio::test]
async fn starttls_with_plain_auth_delivers_a_multipart_message() {
    let relay = Relay {
        offer_starttls: true,
        auth: "PLAIN LOGIN XOAUTH2",
        ..Relay::default()
    };
    let (s, log) = sender(relay, Arc::new(MockTransport::default()));
    let mut msg = message();
    msg.html = "<p>Hello</p>".into();
    msg.text = "Hello\r\n.\r\nstill here".into();
    s.send(
        &cfg(
            Security::Starttls,
            Auth::Plain {
                username: "bot".into(),
                password_ref: SecretRef::new("smtp.pw"),
            },
        ),
        &email(&msg),
    )
    .await
    .unwrap();
    let log = log.lock().unwrap();
    assert!(log.tls_used);
    let idx = |p: &str| log.lines.iter().position(|l| l.starts_with(p)).unwrap();
    assert!(idx("STARTTLS") < idx("AUTH PLAIN"));
    let plain = log.lines[idx("AUTH PLAIN")]
        .trim_start_matches("AUTH PLAIN ")
        .to_owned();
    assert_eq!(STANDARD.decode(plain).unwrap(), b"\0bot\0hunter2");
    assert!(
        log.lines
            .contains(&"RCPT TO:<alice@example.com>".to_owned())
    );
    assert!(log.data.contains("From: palisade@example.com\r\n"));
    assert!(log.data.contains("Reply-To: helpdesk@example.com\r\n"));
    assert!(log.data.contains("Subject: Approval needed\r\n"));
    assert!(
        log.data
            .contains("Date: Thu, 01 Jan 2026 00:00:00 +0000\r\n")
    );
    assert!(log.data.contains("multipart/alternative"));
    let parts = decode_parts(&log.data);
    assert_eq!(parts, ["Hello\r\n.\r\nstill here", "<p>Hello</p>"]);
}

#[tokio::test]
async fn implicit_tls_with_login_auth() {
    let relay = Relay {
        implicit_tls: true,
        auth: "LOGIN",
        ..Relay::default()
    };
    let (s, log) = sender(relay, Arc::new(MockTransport::default()));
    let msg = message();
    s.send(
        &cfg(
            Security::ImplicitTls,
            Auth::Login {
                username: "bot".into(),
                password_ref: SecretRef::new("smtp.pw"),
            },
        ),
        &email(&msg),
    )
    .await
    .unwrap();
    let log = log.lock().unwrap();
    assert!(log.tls_used);
    assert!(log.lines.contains(&STANDARD.encode("bot")));
    assert!(log.lines.contains(&STANDARD.encode("hunter2")));
}

fn xoauth(refresh: bool) -> Auth {
    Auth::Xoauth2 {
        username: "bot@example.com".into(),
        oauth2: OAuth2Config {
            token_url: "https://login.example.com/oauth2/token".into(),
            client_id: "client-1".into(),
            client_secret_ref: SecretRef::new("oauth.secret"),
            scope: "https://mail.example.com/.default".into(),
            refresh_token_ref: refresh.then(|| SecretRef::new("oauth.refresh")),
        },
    }
}

fn token_response(token: &str) -> Result<HttpResponse, NotifyError> {
    Ok(HttpResponse {
        status: 200,
        retry_after_secs: None,
        body: format!("{{\"access_token\":\"{token}\",\"expires_in\":3600}}").into_bytes(),
    })
}

#[tokio::test]
async fn xoauth2_fetches_a_token_from_the_mock_endpoint_and_caches_it() {
    let relay = Relay {
        offer_starttls: true,
        auth: "XOAUTH2",
        ..Relay::default()
    };
    let http = Arc::new(MockTransport::default());
    http.responses
        .lock()
        .unwrap()
        .push(token_response("tok-123"));
    let (s, log) = sender(relay, http.clone());
    let msg = message();
    let c = cfg(Security::Starttls, xoauth(true));
    s.send(&c, &email(&msg)).await.unwrap();
    s.send(&c, &email(&msg)).await.unwrap();

    let reqs = http.requests.lock().unwrap();
    assert_eq!(reqs.len(), 1, "the token is cached");
    assert_eq!(reqs[0].url.path_and_query, "/oauth2/token");
    let form: Vec<(String, String)> = form_urlencoded::parse(&reqs[0].body).into_owned().collect();
    let get = |k: &str| form.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    assert_eq!(get("grant_type"), Some("refresh_token"));
    assert_eq!(get("refresh_token"), Some("refresh-tok"));
    assert_eq!(get("client_secret"), Some("client-secret"));

    let log = log.lock().unwrap();
    let auth = log
        .lines
        .iter()
        .find(|l| l.starts_with("AUTH XOAUTH2 "))
        .unwrap();
    let decoded = STANDARD
        .decode(auth.trim_start_matches("AUTH XOAUTH2 "))
        .unwrap();
    assert_eq!(
        decoded,
        b"user=bot@example.com\x01auth=Bearer tok-123\x01\x01"
    );
}

#[tokio::test]
async fn xoauth2_uses_client_credentials_without_a_refresh_token() {
    let relay = Relay {
        offer_starttls: true,
        auth: "XOAUTH2",
        ..Relay::default()
    };
    let http = Arc::new(MockTransport::default());
    http.responses.lock().unwrap().push(token_response("t"));
    let (s, _) = sender(relay, http.clone());
    let msg = message();
    s.send(&cfg(Security::Starttls, xoauth(false)), &email(&msg))
        .await
        .unwrap();
    let body = String::from_utf8(http.requests.lock().unwrap()[0].body.clone()).unwrap();
    assert!(body.contains("grant_type=client_credentials"), "{body}");
}

#[tokio::test]
async fn a_rejected_xoauth2_token_fails_and_is_dropped_from_the_cache() {
    let relay = Relay {
        offer_starttls: true,
        auth: "XOAUTH2",
        reject_token: true,
        ..Relay::default()
    };
    let http = Arc::new(MockTransport::default());
    http.responses
        .lock()
        .unwrap()
        .extend([token_response("a"), token_response("b")]);
    let (s, _) = sender(relay, http.clone());
    let msg = message();
    let c = cfg(Security::Starttls, xoauth(false));
    assert!(!s.send(&c, &email(&msg)).await.unwrap_err().is_retryable());
    let _ = s.send(&c, &email(&msg)).await;
    assert_eq!(http.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_token_endpoint_error_is_reported_without_secrets() {
    let http = Arc::new(MockTransport::default());
    http.responses.lock().unwrap().push(Ok(HttpResponse {
        status: 401,
        retry_after_secs: None,
        body: b"bad client-secret".to_vec(),
    }));
    let (s, _) = sender(
        Relay {
            offer_starttls: true,
            auth: "XOAUTH2",
            ..Relay::default()
        },
        http,
    );
    let msg = message();
    let e = s
        .send(&cfg(Security::Starttls, xoauth(false)), &email(&msg))
        .await
        .unwrap_err();
    assert!(!e.to_string().contains("client-secret"), "{e}");
}

#[tokio::test]
async fn a_relay_without_starttls_is_refused_before_credentials() {
    let relay = Relay {
        offer_starttls: false,
        auth: "PLAIN",
        ..Relay::default()
    };
    let (s, log) = sender(relay, Arc::new(MockTransport::default()));
    let msg = message();
    let e = s
        .send(
            &cfg(
                Security::Starttls,
                Auth::Plain {
                    username: "bot".into(),
                    password_ref: SecretRef::new("smtp.pw"),
                },
            ),
            &email(&msg),
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("STARTTLS"), "{e}");
    assert!(
        log.lock()
            .unwrap()
            .lines
            .iter()
            .all(|l| !l.starts_with("AUTH"))
    );
}

#[tokio::test]
async fn plaintext_needs_the_lab_flag_and_never_sends_credentials() {
    let relay = Relay {
        auth: "PLAIN",
        ..Relay::default()
    };
    let (s, log) = sender(relay.clone(), Arc::new(MockTransport::default()));
    let msg = message();
    let mut c = cfg(Security::PlaintextLab, Auth::None);
    assert!(matches!(
        s.send(&c, &email(&msg)).await,
        Err(NotifyError::Config(_))
    ));
    c.allow_plaintext_lab = true;
    s.send(&c, &email(&msg)).await.unwrap();
    assert!(!log.lock().unwrap().tls_used);

    c.auth = Auth::Plain {
        username: "bot".into(),
        password_ref: SecretRef::new("smtp.pw"),
    };
    let (s, log) = sender(relay, Arc::new(MockTransport::default()));
    let e = s.send(&c, &email(&msg)).await.unwrap_err();
    assert!(e.to_string().contains("without TLS"), "{e}");
    assert!(
        log.lock()
            .unwrap()
            .lines
            .iter()
            .all(|l| !l.starts_with("AUTH"))
    );
}

#[tokio::test]
async fn transient_relay_errors_are_retryable_and_permanent_ones_are_not() {
    let msg = message();
    for (code, retryable) in [(451, true), (550, false)] {
        let relay = Relay {
            offer_starttls: true,
            rcpt_code: Some(code),
            ..Relay::default()
        };
        let (s, _) = sender(relay, Arc::new(MockTransport::default()));
        let e = s
            .send(&cfg(Security::Starttls, Auth::None), &email(&msg))
            .await
            .unwrap_err();
        assert_eq!(e.is_retryable(), retryable, "{code}: {e}");
    }
}

#[tokio::test]
async fn an_internal_relay_must_be_allowlisted() {
    let (mut s, _) = sender(
        Relay {
            offer_starttls: true,
            ..Relay::default()
        },
        Arc::new(MockTransport::default()),
    );
    s.resolver = Arc::new(StaticResolver::with(&[(MOCK_MAIL_HOST, "10.0.0.25")]));
    let msg = message();
    let c = cfg(Security::Starttls, Auth::None);
    assert!(matches!(
        s.send(&c, &email(&msg)).await,
        Err(NotifyError::Egress(_))
    ));
    s.egress.allow_hosts.push(MOCK_MAIL_HOST.into());
    s.send(&c, &email(&msg)).await.unwrap();
}

#[test]
fn addresses_that_could_inject_are_refused() {
    for bad in [
        "",
        "no-at",
        "a@b",
        "a@.com",
        "a b@example.com",
        "a@example.com\r\nRCPT TO:<x@y.z>",
        "<a@example.com>",
        "a@example.com>",
        "a,b@example.com",
    ] {
        assert!(validate_address(bad).is_err(), "{bad:?}");
    }
    assert!(validate_address("first.last+tag@sub.example.com").is_ok());
}

#[test]
fn subjects_cannot_inject_headers_and_non_ascii_is_encoded() {
    let cfg = cfg(Security::Starttls, Auth::None);
    let mut msg = message();
    msg.subject = "Hi\r\nBcc: x@example.com".into();
    let m = build_mime(&cfg, &email(&msg)).unwrap();
    assert!(m.contains("Subject: Hi  Bcc: x@example.com\r\n"));
    assert!(!m.contains("\r\nBcc:"));
    msg.subject = "Approbation demandée".into();
    let m = build_mime(&cfg, &email(&msg)).unwrap();
    assert!(m.contains("Subject: =?UTF-8?B?"), "{m}");
}

#[test]
fn dot_stuffing_doubles_leading_dots_and_terminates() {
    assert_eq!(dot_stuff("a\r\n.b\r\n"), "a\r\n..b\r\n.\r\n");
    assert_eq!(dot_stuff("a"), "a\r\n.\r\n");
}

#[test]
fn bad_configs_are_refused() {
    let mut c = cfg(Security::Starttls, Auth::None);
    c.from = "bad".into();
    assert!(c.validate().is_err());
    let mut c = cfg(Security::Starttls, Auth::None);
    c.ehlo_name = "bad name".into();
    assert!(c.validate().is_err());
    let mut c = cfg(Security::Starttls, xoauth(false));
    if let Auth::Xoauth2 { oauth2, .. } = &mut c.auth {
        oauth2.token_url = "http://login.example.com/token".into();
    }
    assert!(c.validate().is_err());
}

#[tokio::test]
async fn overlong_reply_lines_are_refused() {
    let (mut client, mut server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let long = format!("220 {}\r\n", "x".repeat(MAX_REPLY_LINE + 10));
        server.write_all(long.as_bytes()).await.unwrap();
        let mut sink = Vec::new();
        let _ = server.read_to_end(&mut sink).await;
    });
    let mut s = Smtp::new(Box::new(std::mem::replace(
        &mut client,
        tokio::io::duplex(1).0,
    )));
    assert!(s.expect(&[220]).await.is_err());
}

#[tokio::test]
async fn xoauth2_isolates_cached_tokens_across_distinct_configs() {
    let relay = Relay {
        offer_starttls: true,
        auth: "XOAUTH2",
        ..Relay::default()
    };
    let http = Arc::new(MockTransport::default());
    http.responses.lock().unwrap().extend([
        token_response("tok-tenant-a"),
        token_response("tok-tenant-b"),
    ]);
    let (mut s, log) = sender(relay, http.clone());
    s.secrets = Arc::new(MapSecrets::with(&[
        ("oauth.secret.a", "secret-a"),
        ("oauth.secret.b", "secret-b"),
    ]));
    let msg = message();

    let cfg_a = cfg(
        Security::Starttls,
        Auth::Xoauth2 {
            username: "bot-a@example.com".into(),
            oauth2: OAuth2Config {
                token_url: "https://login.example.com/tenant-a/oauth2/token".into(),
                client_id: "client-a".into(),
                client_secret_ref: SecretRef::new("oauth.secret.a"),
                scope: "https://mail.example.com/.default".into(),
                refresh_token_ref: None,
            },
        },
    );
    let cfg_b = cfg(
        Security::Starttls,
        Auth::Xoauth2 {
            username: "bot-b@example.com".into(),
            oauth2: OAuth2Config {
                token_url: "https://login.example.com/tenant-b/oauth2/token".into(),
                client_id: "client-b".into(),
                client_secret_ref: SecretRef::new("oauth.secret.b"),
                scope: "https://mail.example.com/.default".into(),
                refresh_token_ref: None,
            },
        },
    );

    // Send twice for each tenant on the shared EmailSender.
    s.send(&cfg_a, &email(&msg)).await.unwrap();
    s.send(&cfg_b, &email(&msg)).await.unwrap();
    s.send(&cfg_a, &email(&msg)).await.unwrap();
    s.send(&cfg_b, &email(&msg)).await.unwrap();

    // Exactly one token fetch per distinct OAuth2 config.
    assert_eq!(http.requests.lock().unwrap().len(), 2);

    let auths: Vec<String> = log
        .lock()
        .unwrap()
        .lines
        .iter()
        .filter_map(|l| l.strip_prefix("AUTH XOAUTH2 "))
        .map(|b64| String::from_utf8(STANDARD.decode(b64).unwrap()).unwrap())
        .collect();
    assert_eq!(auths.len(), 4);
    assert_eq!(
        auths[0],
        "user=bot-a@example.com\x01auth=Bearer tok-tenant-a\x01\x01"
    );
    assert_eq!(
        auths[1],
        "user=bot-b@example.com\x01auth=Bearer tok-tenant-b\x01\x01"
    );
    assert_eq!(auths[2], auths[0]);
    assert_eq!(auths[3], auths[1]);
}

#[tokio::test]
async fn xoauth2_rejection_drops_only_the_rejected_key_and_evicts_when_full() {
    let relay = Relay {
        offer_starttls: true,
        auth: "XOAUTH2",
        reject_token: true,
        ..Relay::default()
    };
    let http = Arc::new(MockTransport::default());
    http.responses
        .lock()
        .unwrap()
        .extend([token_response("tok-b-1"), token_response("tok-b-2")]);
    let (s, _) = sender(relay, http.clone());

    let oauth_a = OAuth2Config {
        token_url: "https://login.example.com/tenant-a/token".into(),
        client_id: "client-a".into(),
        client_secret_ref: SecretRef::new("oauth.secret"),
        scope: "scope-a".into(),
        refresh_token_ref: None,
    };
    let oauth_b = OAuth2Config {
        token_url: "https://login.example.com/tenant-b/token".into(),
        client_id: "client-b".into(),
        client_secret_ref: SecretRef::new("oauth.secret"),
        scope: "scope-b".into(),
        refresh_token_ref: None,
    };
    // Pre-seed Tenant A's token in the cache.
    s.tokens.lock().unwrap().insert(
        OAuth2CacheKey::from_config(&oauth_a),
        CachedToken {
            token: Secret::new("tok-a".into()),
            expires_at: 2_000_000_000,
        },
    );

    let msg = message();
    let cfg_b = cfg(
        Security::Starttls,
        Auth::Xoauth2 {
            username: "bot-b@example.com".into(),
            oauth2: oauth_b.clone(),
        },
    );
    assert!(s.send(&cfg_b, &email(&msg)).await.is_err());
    // Tenant B's key was dropped on rejection, while Tenant A's cached token survived.
    {
        let cache = s.tokens.lock().unwrap();
        assert!(cache.contains_key(&OAuth2CacheKey::from_config(&oauth_a)));
        assert!(!cache.contains_key(&OAuth2CacheKey::from_config(&oauth_b)));
    }

    // Fill cache to capacity with synthetic entries and verify a new insert keeps it bounded.
    {
        let mut cache = s.tokens.lock().unwrap();
        cache.clear();
        for i in 0..MAX_CACHED_TOKENS {
            cache.insert(
                OAuth2CacheKey {
                    token_url: format!("https://login.example.com/t-{i}/token"),
                    client_id: format!("c-{i}"),
                    scope: "mail".into(),
                    client_secret_ref: "oauth.secret".into(),
                    refresh_token_ref: None,
                },
                CachedToken {
                    token: Secret::new(format!("tok-{i}")),
                    expires_at: 1_767_225_600 + 100 + i64::try_from(i).unwrap(),
                },
            );
        }
    }
    let _ = s.access_token(&oauth_b, 1_767_225_600).await.unwrap();
    assert_eq!(s.tokens.lock().unwrap().len(), MAX_CACHED_TOKENS);
}
