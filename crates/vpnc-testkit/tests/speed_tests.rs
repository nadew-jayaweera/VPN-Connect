#![cfg(feature = "testkit")]

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use vpnc_core::conn::backend::LocalProxyBackend;
use vpnc_core::conn::manager::{ConnectionManager, ManagerOptions};
use vpnc_core::engine::runner::PidFile;
use vpnc_core::error::ErrorCode;
use vpnc_core::nettest::speed::{SpeedOptions, SPEED_CHUNK_BYTES};
use vpnc_core::nettest::TestRunner;
use vpnc_core::probe::ProbeVerifier;
use vpnc_core::profile::{ImportSource, ProfileRepo, ProfileSpec, Protocol, Security, Transport};
use vpnc_core::settings::SettingsRepo;
use vpnc_core::store::{Store, DB_FILE_NAME};
use vpnc_core::test_result::TestResultRepo;
use vpnc_core::{Clock, IdGen, SystemClock, UuidGen};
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
        name: "Speed Test".into(),
        protocol: Protocol::Trojan,
        host: "127.0.0.1".into(),
        port: 443,
        user_id: None,
        password: Some("speed-test-pw".into()),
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
async fn throttled_20_mbps_download_and_upload_within_20_percent() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let id_gen: Arc<dyn IdGen> = Arc::new(UuidGen);

    let srv = MockHttpServer::start(MockHttpConfig {
        status: 200,
        throttle_mbps: Some(20.0),
        ..Default::default()
    })
    .await;

    let runner = TestRunner::new(
        Arc::clone(&store),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        None,
    );
    let mut opts = SpeedOptions::with_urls(srv.url("/down?bytes=50000000"), srv.url("/up"), 200);
    opts.window = Duration::from_millis(1600);
    opts.warmup = Duration::from_millis(300);
    opts.progress_interval = Duration::from_millis(200);

    let res = runner.run_speed_with_options(false, &opts).await.unwrap();
    assert!(res.ok, "res={res:?}");
    let dl = res.download_mbps.unwrap();
    let ul = res.upload_mbps.unwrap();
    assert!((16.0..=24.0).contains(&dl), "dl={dl}");
    assert!((16.0..=24.0).contains(&ul), "ul={ul}");
}

#[tokio::test]
async fn data_cap_stops_early_and_respects_cap_plus_one_chunk() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let id_gen: Arc<dyn IdGen> = Arc::new(UuidGen);

    let srv = MockHttpServer::start(MockHttpConfig {
        status: 200,
        ..Default::default()
    })
    .await;

    let runner = TestRunner::new(
        Arc::clone(&store),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        None,
    );
    let mut opts = SpeedOptions::with_urls(srv.url("/down?bytes=50000000"), srv.url("/up"), 1);
    let cap: u64 = 512 * 1024; // 512 KiB
    opts.data_cap_bytes = cap;
    opts.window = Duration::from_secs(5);
    opts.warmup = Duration::from_millis(50);

    let res = runner.run_speed_with_options(false, &opts).await.unwrap();
    let bytes = res.bytes_transferred.unwrap() as u64;
    assert!(
        bytes <= cap + (SPEED_CHUNK_BYTES as u64 * opts.streams as u64),
        "bytes={bytes}, cap={cap}"
    );
}

#[tokio::test]
async fn endpoint_404_and_partial_direction_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let id_gen: Arc<dyn IdGen> = Arc::new(UuidGen);

    let ok_srv = MockHttpServer::start(MockHttpConfig {
        status: 200,
        throttle_mbps: Some(20.0),
        ..Default::default()
    })
    .await;
    let err_srv = MockHttpServer::start(MockHttpConfig {
        status: 404,
        ..Default::default()
    })
    .await;

    let runner = TestRunner::new(
        Arc::clone(&store),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        None,
    );

    // 1. Both 404 -> SPEED_ENDPOINT_UNREACHABLE, no ok = 1 row
    let mut opts1 = SpeedOptions::with_urls(err_srv.url("/down"), err_srv.url("/up"), 50);
    opts1.window = Duration::from_millis(400);
    opts1.warmup = Duration::from_millis(50);
    let res1 = runner.run_speed_with_options(false, &opts1).await.unwrap();
    assert!(!res1.ok);
    assert_eq!(
        res1.error_code.as_deref(),
        Some("SPEED_ENDPOINT_UNREACHABLE")
    );

    // 2. Download succeeds, upload fails (404) -> ok = false, download_mbps Some, upload_mbps None
    let mut opts2 =
        SpeedOptions::with_urls(ok_srv.url("/down?bytes=10000000"), err_srv.url("/up"), 50);
    opts2.window = Duration::from_millis(400);
    opts2.warmup = Duration::from_millis(50);
    let res2 = runner.run_speed_with_options(false, &opts2).await.unwrap();
    assert!(!res2.ok);
    assert!(res2.download_mbps.is_some());
    assert!(res2.upload_mbps.is_none());
    assert!(res2.error_code.is_some());

    let rows = TestResultRepo::new(&store).list(10).unwrap();
    assert!(rows.iter().all(|r| !r.ok));
}

#[tokio::test]
async fn cancel_closes_open_connections_and_single_flight_with_ping() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let id_gen: Arc<dyn IdGen> = Arc::new(UuidGen);

    let srv = MockHttpServer::start(MockHttpConfig {
        status: 200,
        throttle_mbps: Some(5.0),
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

    let mut opts = SpeedOptions::with_urls(srv.url("/down?bytes=50000000"), srv.url("/up"), 50);
    opts.window = Duration::from_secs(5);
    opts.warmup = Duration::from_millis(100);

    let r1 = Arc::clone(&runner);
    let h = tokio::spawn(async move { r1.run_speed_with_options(false, &opts).await });

    tokio::time::sleep(Duration::from_millis(150)).await;
    // Ping cannot run while speed is running
    let ping_err = runner.run_ping(false).await.unwrap_err();
    assert_eq!(ping_err.code, ErrorCode::TestRunning);

    runner.cancel();
    assert!(h.await.unwrap().is_err());

    tokio::time::timeout(Duration::from_secs(2), async {
        while srv.open_connections() > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("open connections should drop to 0 within 2 s");

    let rows = TestResultRepo::new(&store).list(10).unwrap();
    assert!(rows.iter().all(|r| !r.ok));
}

#[tokio::test]
async fn engine_crash_mid_speed_gives_test_aborted_disconnected() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let id_gen: Arc<dyn IdGen> = Arc::new(UuidGen);

    let srv = MockHttpServer::start(MockHttpConfig {
        status: 200,
        throttle_mbps: Some(5.0),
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

    let run_dir = tmp.path().join("run");
    let backend = Arc::new(LocalProxyBackend::new(
        fake_engine_bin(),
        run_dir.clone(),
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
        ManagerOptions::default(),
    );
    mgr.connect(&prof.id, "c1").await.unwrap();

    let runner = Arc::new(TestRunner::new(
        Arc::clone(&store),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        Some(mgr.clone()),
    ));
    let mut opts = SpeedOptions::with_urls(srv.url("/down?bytes=50000000"), srv.url("/up"), 50);
    opts.window = Duration::from_secs(5);
    opts.warmup = Duration::from_millis(100);

    let r1 = Arc::clone(&runner);
    let h = tokio::spawn(async move { r1.run_speed_with_options(true, &opts).await });

    tokio::time::sleep(Duration::from_millis(200)).await;
    let pid_text = std::fs::read_to_string(run_dir.join("engine.pid")).unwrap();
    let pid_info: PidFile = serde_json::from_str(&pid_text).unwrap();
    let _ = std::process::Command::new("kill")
        .args(["-9", &pid_info.pid.to_string()])
        .status();

    let err = h.await.unwrap().unwrap_err();
    assert_eq!(err.code, ErrorCode::TestAbortedDisconnected);
    mgr.shutdown().await.unwrap();
}
