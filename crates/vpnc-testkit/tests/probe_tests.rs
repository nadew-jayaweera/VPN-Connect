#![cfg(feature = "testkit")]

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use vpnc_core::conn::backend::{LocalProxyBackend, Verifier};
use vpnc_core::conn::manager::{ConnectionManager, ManagerOptions};
use vpnc_core::engine::config::{build, write_config, BuildOptions, DEFAULT_TUN_NAME};
use vpnc_core::engine::runner::{EngineRunner, RunnerOptions};
use vpnc_core::error::ErrorCode;
use vpnc_core::probe::{ProbeClient, ProbeVerifier, MAX_PROBE_BODY_BYTES};
use vpnc_core::profile::{ImportSource, ProfileRepo, ProfileSpec, Protocol, Security, Transport};
use vpnc_core::session::{EndReason, SessionRepo};
use vpnc_core::settings::SettingsRepo;
use vpnc_core::store::{Store, DB_FILE_NAME};
use vpnc_core::{Clock, ConnectionMode, ConnectionState, IdGen, SystemClock, UuidGen};
use vpnc_testkit::{MockHttpConfig, MockHttpServer};

fn fake_engine_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fake-engine"))
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn sample_spec() -> ProfileSpec {
    ProfileSpec {
        name: "Probe Test".into(),
        protocol: Protocol::Trojan,
        host: "127.0.0.1".into(),
        port: 443,
        user_id: None,
        password: Some("probe-test-pw".into()),
        ss_method: None,
        vmess_security: None,
        flow: None,
        transport: Transport::Tcp,
        transport_host: None,
        transport_path: None,
        grpc_service_name: None,
        security: Security::Tls,
        sni: Some("127.0.0.1".into()),
        alpn: None,
        fingerprint: None,
        allow_insecure: false,
        reality_public_key: None,
        reality_short_id: None,
    }
}

#[tokio::test]
async fn probe_verification_fallback_wrong_creds_and_500_attempts() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    let primary = MockHttpServer::start(MockHttpConfig {
        status: 204,
        ..Default::default()
    })
    .await;
    let fallback = MockHttpServer::start(MockHttpConfig {
        status: 204,
        ..Default::default()
    })
    .await;
    let exit_ip_srv = MockHttpServer::start(MockHttpConfig {
        status: 200,
        body: b"198.51.100.42\n".to_vec(),
        ..Default::default()
    })
    .await;

    let settings = SettingsRepo::new(&store, clock.as_ref());
    settings.set("probe_url", &primary.url("/204")).unwrap();
    settings
        .set("probe_fallback_url", &fallback.url("/204"))
        .unwrap();
    settings
        .set("exit_ip_url", &exit_ip_srv.url("/ip"))
        .unwrap();

    let probe_port = free_port();
    let cfg = build(
        &sample_spec(),
        &BuildOptions {
            mode: ConnectionMode::Proxy,
            proxy_port: free_port(),
            probe_port,
            probe_username: "probe_u".into(),
            probe_password: "probe_p".into(),
            tun_name: DEFAULT_TUN_NAME.into(),
        },
    )
    .unwrap();
    let cfg_path = write_config(tmp.path(), &cfg).unwrap();
    let mut proc = EngineRunner::start(RunnerOptions::new(
        fake_engine_bin(),
        cfg_path,
        tmp.path().to_path_buf(),
        probe_port,
    ))
    .await
    .unwrap();

    let mut verifier = ProbeVerifier::new(Arc::clone(&store), Arc::clone(&clock));
    verifier.attempt_delay = Duration::from_millis(10);

    // 1. Passes through fake-engine + mock server; direct and tunnel exit IP are equal -> exit_ip_unchanged = true
    let outcome = verifier
        .verify(probe_port, "probe_u", "probe_p")
        .await
        .unwrap();
    assert_eq!(outcome.exit_ip.as_deref(), Some("198.51.100.42"));
    assert!(outcome.exit_ip_unchanged);

    // 2. Exit-IP failure does not fail verification
    exit_ip_srv.config.lock().unwrap().status = 500;
    let outcome2 = verifier
        .verify(probe_port, "probe_u", "probe_p")
        .await
        .unwrap();
    assert!(outcome2.exit_ip.is_none());

    // 3. Fallback rescues failing primary
    primary.config.lock().unwrap().status = 500;
    let outcome3 = verifier
        .verify(probe_port, "probe_u", "probe_p")
        .await
        .unwrap();
    assert!(outcome3.exit_ip.is_none());

    // 4. Both returning 500 fails after exactly 3 attempts
    primary.requests.store(0, Ordering::SeqCst);
    fallback.requests.store(0, Ordering::SeqCst);
    fallback.config.lock().unwrap().status = 500;
    let err = verifier
        .verify(probe_port, "probe_u", "probe_p")
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ConnectVerifyFailed);
    assert_eq!(primary.request_count(), 3);
    assert_eq!(fallback.request_count(), 3);

    // 5. Wrong SOCKS credentials fail verification
    primary.config.lock().unwrap().status = 204;
    let err_creds = verifier
        .verify(probe_port, "wrong_u", "wrong_p")
        .await
        .unwrap_err();
    assert_eq!(err_creds.code, ErrorCode::ConnectVerifyFailed);

    // 6. Probe port without credentials refuses request
    let no_auth_client = ProbeClient::via_socks(probe_port, "", "").unwrap();
    assert!(no_auth_client
        .get(&primary.url("/204"), Duration::from_secs(1))
        .await
        .is_err());

    proc.stop().await.unwrap();
}

#[tokio::test]
async fn redirect_limit_and_1mib_body_cap() {
    let srv = MockHttpServer::start(MockHttpConfig {
        status: 200,
        body: vec![b'x'; MAX_PROBE_BODY_BYTES + 4096],
        ..Default::default()
    })
    .await;

    let client = ProbeClient::direct().unwrap();
    let resp = client
        .get(&srv.url("/big"), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body.len(), MAX_PROBE_BODY_BYTES);

    // 3 redirects succeed, 4 redirects fail
    srv.config.lock().unwrap().body = b"ok".to_vec();
    srv.config.lock().unwrap().redirect_hops = 3;
    let ok_redir = client
        .get(&srv.url("/hop/0"), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ok_redir.status, 200);

    srv.config.lock().unwrap().redirect_hops = 4;
    let err_redir = client
        .get(&srv.url("/hop/0"), Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(err_redir.code, ErrorCode::ConnectVerifyFailed);
}

#[tokio::test]
async fn full_manager_flow_and_watchdog_with_fake_engine() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let id_gen: Arc<dyn IdGen> = Arc::new(UuidGen);

    let primary = MockHttpServer::start(MockHttpConfig {
        status: 204,
        ..Default::default()
    })
    .await;
    let fallback = MockHttpServer::start(MockHttpConfig {
        status: 204,
        ..Default::default()
    })
    .await;
    let settings = SettingsRepo::new(&store, clock.as_ref());
    settings.set("probe_url", &primary.url("/204")).unwrap();
    settings
        .set("probe_fallback_url", &fallback.url("/204"))
        .unwrap();
    settings.set("exit_ip_enabled", "false").unwrap();

    let repo = ProfileRepo::new(&store, clock.as_ref(), id_gen.as_ref());
    let prof = repo.create(&sample_spec(), ImportSource::Manual).unwrap();

    let backend = Arc::new(LocalProxyBackend::new(
        fake_engine_bin(),
        tmp.path().join("run"),
        tmp.path().join("data"),
        free_port(),
    ));
    let mut verifier = ProbeVerifier::new(Arc::clone(&store), Arc::clone(&clock));
    verifier.attempt_delay = Duration::from_millis(10);
    let verifier = Arc::new(verifier);

    let mgr = ConnectionManager::spawn(
        Arc::clone(&store),
        backend,
        verifier,
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        ManagerOptions {
            watchdog_interval: Duration::from_millis(80),
            ..Default::default()
        },
    );

    let st = mgr.connect(&prof.id, "req-1").await.unwrap();
    assert_eq!(st.state, ConnectionState::Connected);

    // One transient failure changes nothing
    primary.config.lock().unwrap().status = 500;
    fallback.config.lock().unwrap().status = 500;
    tokio::time::sleep(Duration::from_millis(100)).await;
    primary.config.lock().unwrap().status = 204;
    fallback.config.lock().unwrap().status = 204;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(mgr.status().state, ConnectionState::Connected);

    // 3 consecutive watchdog failures -> Failed with CONNECT_VERIFY_FAILED and session VerifyFailed
    primary.config.lock().unwrap().status = 500;
    fallback.config.lock().unwrap().status = 500;
    let mut rx = mgr.subscribe();
    tokio::time::timeout(Duration::from_secs(3), async {
        while rx.borrow().state != ConnectionState::Failed {
            rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    assert_eq!(
        mgr.status().last_error,
        Some(ErrorCode::ConnectVerifyFailed)
    );
    let sessions = SessionRepo::new(&store, clock.as_ref(), id_gen.as_ref())
        .list_all()
        .unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].end_reason, Some(EndReason::VerifyFailed));

    mgr.shutdown().await.unwrap();
}
