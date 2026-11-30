#![cfg(feature = "testkit")]

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use vpnc_core::audit::{AuditEvent, AuditRepo};
use vpnc_core::conn::backend::LocalProxyBackend;
use vpnc_core::conn::manager::{ConnectionManager, ManagerOptions};
use vpnc_core::error::ErrorCode;
use vpnc_core::nettest::TestRunner;
use vpnc_core::probe::ProbeVerifier;
use vpnc_core::profile::{ImportSource, ProfileRepo, ProfileSpec, Protocol, Security, Transport};
use vpnc_core::settings::SettingsRepo;
use vpnc_core::store::{Store, DB_FILE_NAME};
use vpnc_core::test_result::TestResultRepo;
use vpnc_core::{Clock, ConnectionMode, ConnectionState, IdGen, SystemClock, UuidGen};
use vpnc_testkit::{AlwaysOkVerifier, FakeBackend, MockHttpConfig, MockHttpServer};

fn fake_engine_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fake-engine"))
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn sample_spec() -> ProfileSpec {
    ProfileSpec {
        name: "Ping Test".into(),
        protocol: Protocol::Trojan,
        host: "127.0.0.1".into(),
        port: 443,
        user_id: None,
        password: Some("ping-test-pw".into()),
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
async fn ping_delay_loss_all_dropped_and_disconnected_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let id_gen: Arc<dyn IdGen> = Arc::new(UuidGen);

    let srv = MockHttpServer::start(MockHttpConfig {
        status: 204,
        delay: Duration::from_millis(50),
        ..Default::default()
    })
    .await;

    let settings = SettingsRepo::new(&store, clock.as_ref());
    settings.set("probe_url", &srv.url("/204")).unwrap();

    let mut runner = TestRunner::new(
        Arc::clone(&store),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        None,
    );
    runner.ping_sample_delay = Duration::from_millis(10);

    // 1. Disconnected with require_tunnel = true -> NOT_CONNECTED
    let err_nc = runner.run_ping(true).await.unwrap_err();
    assert_eq!(err_nc.code, ErrorCode::NotConnected);

    // 2. Fixed 50 ms delay while disconnected -> through_tunnel = false, median 40..120 ms, loss 0
    let mut rx = runner.subscribe_progress();
    let res = runner.run_ping(false).await.unwrap();
    assert!(!res.through_tunnel);
    assert!(res.ok);
    let median = res.ping_median_ms.unwrap();
    assert!((40.0..=120.0).contains(&median), "median={median}");
    assert_eq!(res.ping_loss_percent, Some(0.0));
    assert!(rx.try_recv().is_ok());

    // 3. 2 of 5 samples dropped -> ping_loss_percent = 40.0
    srv.requests.store(0, std::sync::atomic::Ordering::SeqCst);
    {
        let mut cfg = srv.config.lock().unwrap();
        cfg.delay = Duration::ZERO;
        // Request 1 is warm-up; requests 2..=6 are samples 1..=5.
        cfg.drop_on_requests = vec![3, 5];
    }
    let res2 = runner.run_ping(false).await.unwrap();
    assert!(res2.ok);
    assert_eq!(res2.ping_loss_percent, Some(40.0));

    // 4. All dropped -> ok = false, PING_FAILED, loss 100
    {
        let mut cfg = srv.config.lock().unwrap();
        cfg.drop_on_requests.clear();
        cfg.drop_connection = true;
    }
    let res3 = runner.run_ping(false).await.unwrap();
    assert!(!res3.ok);
    assert_eq!(res3.error_code.as_deref(), Some("PING_FAILED"));
    assert_eq!(res3.ping_loss_percent, Some(100.0));

    let audits = AuditRepo::new(&store, clock.as_ref())
        .list(10, None)
        .unwrap();
    assert!(audits.iter().any(|a| a.event == AuditEvent::TestRun));
}

#[tokio::test]
async fn ping_cancel_and_single_flight_test_running() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let id_gen: Arc<dyn IdGen> = Arc::new(UuidGen);

    let srv = MockHttpServer::start(MockHttpConfig {
        status: 204,
        delay: Duration::from_millis(120),
        ..Default::default()
    })
    .await;
    SettingsRepo::new(&store, clock.as_ref())
        .set("probe_url", &srv.url("/204"))
        .unwrap();

    let runner = Arc::new(TestRunner::new(
        Arc::clone(&store),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        None,
    ));

    let r1 = Arc::clone(&runner);
    let h = tokio::spawn(async move { r1.run_ping(false).await });

    tokio::time::sleep(Duration::from_millis(50)).await;
    let err_busy = runner.run_ping(false).await.unwrap_err();
    assert_eq!(err_busy.code, ErrorCode::TestRunning);

    runner.cancel();
    assert!(h.await.unwrap().is_err());

    let rows = TestResultRepo::new(&store).list(10).unwrap();
    assert!(rows.iter().all(|r| !r.ok));
}

#[tokio::test]
async fn ping_aborts_on_engine_crash_mid_test() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let id_gen: Arc<dyn IdGen> = Arc::new(UuidGen);

    let srv = MockHttpServer::start(MockHttpConfig {
        status: 204,
        delay: Duration::from_millis(80),
        ..Default::default()
    })
    .await;
    let settings = SettingsRepo::new(&store, clock.as_ref());
    settings.set("probe_url", &srv.url("/204")).unwrap();
    settings
        .set("probe_fallback_url", &srv.url("/204"))
        .unwrap();
    settings.set("exit_ip_enabled", "false").unwrap();
    settings.set("auto_ping_after_connect", "false").unwrap();

    let repo = ProfileRepo::new(&store, clock.as_ref(), id_gen.as_ref());
    let prof = repo.create(&sample_spec(), ImportSource::Manual).unwrap();

    let backend = Arc::new(FakeBackend::new(ConnectionMode::Proxy));
    let verifier = Arc::new(AlwaysOkVerifier);
    let mgr = ConnectionManager::spawn(
        Arc::clone(&store),
        backend.clone(),
        verifier,
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        ManagerOptions::default(),
    );

    mgr.connect(&prof.id, "c1").await.unwrap();

    let mut runner = TestRunner::new(
        Arc::clone(&store),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        Some(mgr.clone()),
    );
    runner.ping_sample_delay = Duration::from_millis(120);
    let runner = Arc::new(runner);

    let r1 = Arc::clone(&runner);
    let h = tokio::spawn(async move { r1.run_ping(true).await });

    tokio::time::sleep(Duration::from_millis(60)).await;
    backend.trigger_crash();

    let err = h.await.unwrap().unwrap_err();
    assert_eq!(err.code, ErrorCode::TestAbortedDisconnected);
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(mgr.status().state, ConnectionState::Failed);
    assert_eq!(mgr.status().last_error, Some(ErrorCode::EngineCrashed));

    mgr.shutdown().await.unwrap();
}

#[tokio::test]
async fn auto_ping_after_connect_links_session_and_failure_keeps_connected() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let id_gen: Arc<dyn IdGen> = Arc::new(UuidGen);

    let srv = MockHttpServer::start(MockHttpConfig {
        status: 204,
        ..Default::default()
    })
    .await;
    let settings = SettingsRepo::new(&store, clock.as_ref());
    settings.set("probe_url", &srv.url("/204")).unwrap();
    settings
        .set("probe_fallback_url", &srv.url("/204"))
        .unwrap();
    settings.set("exit_ip_enabled", "false").unwrap();
    settings.set("auto_ping_after_connect", "true").unwrap();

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
    let mgr = ConnectionManager::spawn(
        Arc::clone(&store),
        backend,
        Arc::new(verifier),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        ManagerOptions::default(),
    );

    let mut runner = TestRunner::new(
        Arc::clone(&store),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        Some(mgr.clone()),
    );
    runner.ping_sample_delay = Duration::from_millis(5);
    runner.ping_sample_timeout = Duration::from_millis(150);
    let runner = Arc::new(runner);
    let _auto_handle = runner.spawn_auto_ping_listener(&mgr);

    let st = mgr.connect(&prof.id, "c-auto").await.unwrap();
    let sid = st.session_id.clone().unwrap();

    // Wait for auto-ping row to be persisted.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let rows = TestResultRepo::new(&store).list_for_session(&sid).unwrap();
            if !rows.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    let rows = TestResultRepo::new(&store).list_for_session(&sid).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].through_tunnel);
    assert!(rows[0].ok);

    // Even if auto-ping fails, connection stays Connected.
    mgr.disconnect("d1").await.unwrap();
    srv.config.lock().unwrap().drop_connection = true;
    // Use AlwaysOkVerifier-like behavior via fallback while primary drops:
    let fallback = MockHttpServer::start(MockHttpConfig {
        status: 204,
        ..Default::default()
    })
    .await;
    settings
        .set("probe_fallback_url", &fallback.url("/204"))
        .unwrap();

    let st2 = mgr.connect(&prof.id, "c-auto-2").await.unwrap();
    let sid2 = st2.session_id.clone().unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let rows = TestResultRepo::new(&store).list_for_session(&sid2).unwrap();
            if !rows.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    let rows2 = TestResultRepo::new(&store).list_for_session(&sid2).unwrap();
    assert!(!rows2[0].ok);
    assert_eq!(rows2[0].error_code.as_deref(), Some("PING_FAILED"));
    assert_eq!(mgr.status().state, ConnectionState::Connected);

    mgr.shutdown().await.unwrap();
}
