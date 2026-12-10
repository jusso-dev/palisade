//! `pal agent diag connectivity` against the stand-in server (#239): every
//! step for a reachable endpoint, failover order, relays, pin mismatch with
//! no request sent, a refused device certificate, and unreachable routes.
use super::*;
use crate::comms::diag;
use palisade_policy::model::{CommsEndpoint, EndpointMode};

struct Enrolled {
    env: Env,
    config: CommsConfig,
    machine: Machine,
    primary: Endpoint,
}

async fn enrolled(tag: &str) -> Enrolled {
    let env = start("ABCDEFGHJKMN").await;
    let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
    let config = CommsConfig {
        data_dir: data_dir(tag),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        ..CommsConfig::default()
    };
    let (identity, _) = load_or_enrol(
        &config,
        Box::new(machine.clone()),
        device_facts("diag-connectivity").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let primary = Endpoint::parse(&identity.checkin_url).unwrap();
    Enrolled {
        env,
        config,
        machine,
        primary,
    }
}

/// A local port nothing listens on.
async fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    port
}

fn requests(env: &Env) -> usize {
    env.server.state.lock().unwrap().check_ins.len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_enrolled_device_reports_every_step_for_its_endpoint() {
    let e = enrolled("diag-ok").await;
    let report = diag::run(&e.config, Box::new(e.machine.clone()), None, now())
        .await
        .unwrap();
    assert_eq!(report.endpoints.len(), 1);
    let ep = &report.endpoints[0];
    assert_eq!(ep.url, e.primary.to_string());
    assert_eq!(ep.via, Some(palisade_proto::comms::overlay::Via::Direct));
    for step in [&ep.dns, &ep.tcp, &ep.tls, &ep.mtls, &ep.rpc] {
        assert!(step.is_ok(), "{report:#?}");
    }
    assert_eq!(report.exit_code(), 0);
    if cfg!(unix) {
        let mtu = ep.path_mtu.expect("the OS reports the MSS");
        assert!((576..=65_575).contains(&mtu), "{mtu}");
    }
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["endpoints"][0]["via"], "direct");
    assert_eq!(json["endpoints"][0]["rpc"]["status"], "ok");
    let text = report.render_text();
    assert!(
        text.contains("(via direct)") && text.contains("rpc  ok"),
        "{text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_outside_the_pins_stops_at_tls_with_no_request_sent() {
    let e = enrolled("diag-mitm").await;
    // A man in the middle presents a chain from another CA.
    let other = Pki::new();
    e.env
        .agent_tls
        .store(tls_config(&other, Some(&e.env.server.pki.issuing)));
    let before = requests(&e.env);
    let report = diag::run(&e.config, Box::new(e.machine.clone()), None, now())
        .await
        .unwrap();
    let ep = &report.endpoints[0];
    assert!(ep.dns.is_ok() && ep.tcp.is_ok());
    assert_eq!(
        ep.tls,
        diag::Step::Failed {
            error: tls::PIN_MISMATCH.to_owned()
        }
    );
    assert_eq!(ep.mtls, diag::Step::Skipped);
    assert_eq!(ep.rpc, diag::Step::Skipped);
    assert_eq!(report.exit_code(), 3);
    assert_eq!(requests(&e.env), before, "no data exchanged");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_device_certificate_fails_the_mtls_step() {
    let e = enrolled("diag-revoked").await;
    e.env
        .server
        .state
        .lock()
        .unwrap()
        .devices
        .values_mut()
        .for_each(|d| d.2 = true);
    let report = diag::run(&e.config, Box::new(e.machine.clone()), None, now())
        .await
        .unwrap();
    let ep = &report.endpoints[0];
    assert!(ep.tls.is_ok(), "{ep:#?}");
    assert!(
        matches!(&ep.mtls, diag::Step::Failed { error } if error.contains("refused the device certificate")),
        "{ep:#?}"
    );
    assert_eq!(ep.rpc, diag::Step::Skipped);
    assert_eq!(report.exit_code(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failover_order_relays_and_dead_routes_are_reported_per_endpoint() {
    let e = enrolled("diag-failover").await;
    let identity = IdentityStore::new(&e.config.data_dir, Box::new(e.machine.clone()))
        .load()
        .unwrap()
        .unwrap();
    let (_, set) = anchor_of(&identity, now()).unwrap();
    let tls = tls::enrolled_config_with_options(
        Arc::new(arc_swap::ArcSwap::from_pointee(set)),
        tls::SharedClientIdentity::new_device(identity.chain.clone(), identity.key.clone()),
        &tls::TlsOptions {
            crypto_profile: tls::CryptoProfile::Default,
            trust_mode: tls::TrustMode::Pinned,
            os_roots: None,
        },
    )
    .unwrap();
    let port = e.primary.port;
    let relay = relay::RelayServer::spawn(
        relay::RelayConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            vec![relay::UpstreamTarget::new(
                "localhost",
                port,
                SocketAddr::from(([127, 0, 0, 1], port)),
            )],
        ),
        Arc::new(crate::platform::SystemClock),
    )
    .await
    .unwrap();
    let dead = closed_port().await;
    let ep = |url: String, priority| CommsEndpoint {
        url,
        priority,
        mode: EndpointMode::Failover,
    };
    // The overlay route is down, then a relay, then the direct name.
    let plan = diag::plan(
        &e.primary,
        &[
            ep(format!("https://localhost:{port}"), 2),
            ep(format!("http://{}", relay.addr()), 1),
            ep(format!("https://127.0.0.1:{dead}"), 0),
            ep("https://no-such-host.invalid:8444".to_owned(), 3),
        ],
    );
    let report = diag::probe_plan(&plan, tls).await;
    let urls: Vec<_> = report.endpoints.iter().map(|r| r.url.clone()).collect();
    assert_eq!(
        urls,
        [
            format!("https://127.0.0.1:{dead}"),
            format!("http://{}", relay.addr()),
            format!("https://localhost:{port}"),
            "https://no-such-host.invalid:8444".to_owned(),
        ]
    );
    let [down, relayed, direct, unknown] = &report.endpoints[..] else {
        panic!("{report:#?}");
    };
    assert!(down.dns.is_ok());
    assert!(matches!(down.tcp, diag::Step::Failed { .. }), "{down:#?}");
    assert_eq!(down.tls, diag::Step::Skipped);
    assert_eq!(
        relayed.via,
        Some(palisade_proto::comms::overlay::Via::Relay)
    );
    assert!(relayed.reachable(), "{relayed:#?}");
    assert!(direct.reachable(), "{direct:#?}");
    assert!(
        matches!(unknown.dns, diag::Step::Failed { .. }),
        "{unknown:#?}"
    );
    // Only a fallback answers.
    assert_eq!(report.exit_code(), 1);
    relay.shutdown().await;
}

#[tokio::test]
async fn before_enrolment_the_install_pin_is_checked_and_mtls_is_reported_missing() {
    let env = start("ABCDEFGHJKMN").await;
    let server = Endpoint::parse(&format!("https://localhost:{}", env.enrol_addr.port())).unwrap();
    let config = CommsConfig {
        data_dir: data_dir("diag-unenrolled"),
        bootstrap: Some((server.clone(), env.server.pki.pin())),
        ..CommsConfig::default()
    };
    let report = diag::run(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        None,
        now(),
    )
    .await
    .unwrap();
    let ep = &report.endpoints[0];
    assert_eq!(ep.url, server.to_string());
    assert!(ep.tls.is_ok(), "{ep:#?}");
    assert!(
        matches!(&ep.mtls, diag::Step::Failed { error } if error.contains("not enrolled")),
        "{ep:#?}"
    );

    // A wrong install pin is a pin mismatch, not a connection error.
    let config = CommsConfig {
        bootstrap: Some((server, Sha256Hex::from_bytes([0xaa; 32]))),
        ..config
    };
    let report = diag::run(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        None,
        now(),
    )
    .await
    .unwrap();
    assert_eq!(
        report.endpoints[0].tls,
        diag::Step::Failed {
            error: tls::PIN_MISMATCH.to_owned()
        }
    );

    // Nothing configured at all.
    let none = CommsConfig {
        data_dir: data_dir("diag-nothing"),
        ..CommsConfig::default()
    };
    let err = diag::run(
        &none,
        Box::new(MemoryProtector::new().unwrap()),
        None,
        now(),
    )
    .await
    .unwrap_err();
    assert!(err.contains("not enrolled"), "{err}");
}
