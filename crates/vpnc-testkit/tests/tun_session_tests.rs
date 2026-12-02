#![cfg(unix)]

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UnixStream;
use tokio::sync::oneshot;
use vpnc_core::error::ErrorCode;
use vpnc_core::helper_proto::{
    read_frame, write_frame, HelperClient, HelperEvent, HelperRequest, HelperResponse,
    HelperTunnelState, HelperWireRequest, PROTOCOL_VERSION,
};
use vpnc_core::netguard::NetworkSnapshot;
use vpnc_core::profile::{ProfileSpec, Protocol, Security, Transport};
use vpnc_helper::{HelperDaemonConfig, HelperServer, HelperStateFile};
use vpnc_testkit::FakeNetworkGuard;

fn fake_engine_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fake-engine"))
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn write_helper_toml(dir: &Path, engine_path: &Path) -> PathBuf {
    let p = dir.join("helper.toml");
    fs::write(&p, format!("engine_path = \"{}\"\n", engine_path.display())).unwrap();
    p
}

fn write_allowed_users(dir: &Path, uids: &[u32]) -> PathBuf {
    let p = dir.join("allowed_users");
    let body = uids
        .iter()
        .map(|u| u.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&p, format!("{body}\n")).unwrap();
    p
}

fn sample_spec() -> ProfileSpec {
    ProfileSpec {
        name: "TUN Session Test".into(),
        protocol: Protocol::Trojan,
        host: "127.0.0.1".into(),
        port: 443,
        user_id: None,
        password: Some("tun-secret-pw".into()),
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
async fn tun_connect_disconnect_auth_busy_and_cmdline_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = fake_engine_bin();
    let conf = write_helper_toml(tmp.path(), &engine);
    let users = write_allowed_users(tmp.path(), &[1000, 1001]);
    let sock = tmp.path().join("run/helper.sock");
    let state_path = tmp.path().join("run/state.json");
    let session_dir = tmp.path().join("run/session");
    let guard = Arc::new(FakeNetworkGuard::new());
    let injected_uid = Arc::new(AtomicU32::new(1000));
    let uid_reader = Arc::clone(&injected_uid);

    let cfg = HelperDaemonConfig {
        socket_path: sock.clone(),
        allowed_users_path: users,
        config_path: conf,
        state_path: state_path.clone(),
        session_dir: session_dir.clone(),
        require_root_engine_owner: false,
        check_tun_ready: false,
        peer_uid_fn: Arc::new(move |_| Ok(uid_reader.load(Ordering::Acquire))),
        network_guard: guard.clone(),
    };
    let server = HelperServer::bind_and_init(cfg).await.unwrap();
    let (tx, rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        server
            .run(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });

    let client = HelperClient::new(sock.clone());
    let probe_port = free_port();
    let resp = client
        .request(&HelperRequest::Connect {
            spec: Box::new(sample_spec()),
            probe_port,
            probe_username: "CANARY_PROBE_USER".into(),
            probe_password: "CANARY_PROBE_SECRET".into(),
            session_id: "sess-1".into(),
            tun_name: None,
        })
        .await
        .unwrap();
    assert_eq!(
        resp,
        HelperResponse::Connected {
            tun_name: "vpnc0".into(),
            probe_port,
        }
    );

    // Config and state files must be mode 0600
    let cfg_path = session_dir.join("config.json");
    assert!(cfg_path.exists());
    assert!(state_path.exists());
    assert_eq!(
        fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&state_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Assert probe credentials do not appear in /proc/<pid>/cmdline
    let st: HelperStateFile =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    let cmdline = fs::read(format!("/proc/{}/cmdline", st.pid)).unwrap();
    let cmdline_str = String::from_utf8_lossy(&cmdline);
    assert!(!cmdline_str.contains("CANARY_PROBE_USER"));
    assert!(!cmdline_str.contains("CANARY_PROBE_SECRET"));
    assert!(!cmdline_str.contains("tun-secret-pw"));

    // Second Connect gives BUSY
    let err_busy = client
        .request(&HelperRequest::Connect {
            spec: Box::new(sample_spec()),
            probe_port: free_port(),
            probe_username: "u".into(),
            probe_password: "p".into(),
            session_id: "sess-2".into(),
            tun_name: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err_busy.code, ErrorCode::Busy);

    // Non-owner Disconnect (uid 1001 != owner 1000) gives HELPER_UNAUTHORIZED
    injected_uid.store(1001, Ordering::Release);
    let err_unauth = client
        .request(&HelperRequest::Disconnect)
        .await
        .unwrap_err();
    assert_eq!(err_unauth.code, ErrorCode::HelperUnauthorized);

    // Owner Disconnect succeeds and removes config & state files
    injected_uid.store(1000, Ordering::Release);
    assert_eq!(
        client.request(&HelperRequest::Disconnect).await.unwrap(),
        HelperResponse::Ok
    );
    assert!(!cfg_path.exists());
    assert!(!state_path.exists());
    assert!(guard.snapshot_calls.load(Ordering::SeqCst) >= 1);
    assert!(guard.diff_calls.load(Ordering::SeqCst) >= 1);

    let _ = tx.send(());
    handle.await.unwrap();
}

#[tokio::test]
async fn dirty_diff_gives_teardown_incomplete_then_repair_clears() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = fake_engine_bin();
    let conf = write_helper_toml(tmp.path(), &engine);
    let users = write_allowed_users(tmp.path(), &[1000, 1001]);
    let sock = tmp.path().join("run/helper.sock");
    let state_path = tmp.path().join("run/state.json");
    let session_dir = tmp.path().join("run/session");
    let guard = Arc::new(FakeNetworkGuard::new());
    let injected_uid = Arc::new(AtomicU32::new(1000));
    let uid_reader = Arc::clone(&injected_uid);

    let cfg = HelperDaemonConfig {
        socket_path: sock.clone(),
        allowed_users_path: users,
        config_path: conf,
        state_path: state_path.clone(),
        session_dir: session_dir.clone(),
        require_root_engine_owner: false,
        check_tun_ready: false,
        peer_uid_fn: Arc::new(move |_| Ok(uid_reader.load(Ordering::Acquire))),
        network_guard: guard.clone(),
    };
    let server = HelperServer::bind_and_init(cfg).await.unwrap();
    let (tx, rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        server
            .run(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });

    let client = HelperClient::new(sock.clone());
    client
        .request(&HelperRequest::Connect {
            spec: Box::new(sample_spec()),
            probe_port: free_port(),
            probe_username: "u".into(),
            probe_password: "p".into(),
            session_id: "sess-dirty".into(),
            tun_name: None,
        })
        .await
        .unwrap();

    guard.dirty.store(true, Ordering::SeqCst);
    guard.fail_restore.store(true, Ordering::SeqCst);

    let err = client
        .request(&HelperRequest::Disconnect)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::TeardownIncomplete);
    assert!(guard.restore_calls.load(Ordering::SeqCst) >= 1);

    // Any allowed uid (e.g. 1001) can run Repair once restore can succeed
    guard.fail_restore.store(false, Ordering::SeqCst);
    injected_uid.store(1001, Ordering::Release);
    assert_eq!(
        client.request(&HelperRequest::Repair).await.unwrap(),
        HelperResponse::Ok
    );
    assert!(!guard.dirty.load(Ordering::SeqCst));
    assert!(guard.cleanup_stale_calls.load(Ordering::SeqCst) >= 1);

    let _ = tx.send(());
    handle.await.unwrap();
}

#[tokio::test]
async fn engine_crash_emits_event_and_tears_down() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = fake_engine_bin();
    let conf = write_helper_toml(tmp.path(), &engine);
    let uid = vpnc_core::paths::current_uid();
    let users = write_allowed_users(tmp.path(), &[uid]);
    let sock = tmp.path().join("run/helper.sock");
    let state_path = tmp.path().join("run/state.json");
    let session_dir = tmp.path().join("run/session");
    let guard = Arc::new(FakeNetworkGuard::new());

    let cfg = HelperDaemonConfig {
        socket_path: sock.clone(),
        allowed_users_path: users,
        config_path: conf,
        state_path: state_path.clone(),
        session_dir: session_dir.clone(),
        require_root_engine_owner: false,
        check_tun_ready: false,
        peer_uid_fn: Arc::new(vpnc_helper::default_peer_uid),
        network_guard: guard.clone(),
    };
    let server = HelperServer::bind_and_init(cfg).await.unwrap();
    let (tx, rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        server
            .run(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });

    // Subscribe to events
    let mut sub_stream = UnixStream::connect(&sock).await.unwrap();
    let sub_wire = HelperWireRequest {
        protocol_version: PROTOCOL_VERSION,
        request_id: "sub-1".into(),
        request: HelperRequest::Subscribe,
    };
    write_frame(&mut sub_stream, &serde_json::to_vec(&sub_wire).unwrap())
        .await
        .unwrap();
    let ack: HelperResponse =
        serde_json::from_slice(&read_frame(&mut sub_stream).await.unwrap()).unwrap();
    assert_eq!(ack, HelperResponse::Ok);

    let client = HelperClient::new(sock.clone());
    client
        .request(&HelperRequest::Connect {
            spec: Box::new(sample_spec()),
            probe_port: free_port(),
            probe_username: "u".into(),
            probe_password: "p".into(),
            session_id: "sess-crash".into(),
            tun_name: None,
        })
        .await
        .unwrap();

    let st: HelperStateFile =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    unsafe {
        libc::kill(st.pid as i32, libc::SIGKILL);
    }

    // Read events until EngineExited and StateChanged(Failed, EngineCrashed)
    let mut saw_exited = false;
    let mut saw_failed = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && !(saw_exited && saw_failed) {
        if let Ok(Ok(bytes)) =
            tokio::time::timeout(Duration::from_millis(500), read_frame(&mut sub_stream)).await
        {
            if let Ok(ev) = serde_json::from_slice::<HelperEvent>(&bytes) {
                match ev {
                    HelperEvent::EngineExited { .. } => saw_exited = true,
                    HelperEvent::StateChanged {
                        state: HelperTunnelState::Failed,
                        error_code: Some(ErrorCode::EngineCrashed),
                    } => saw_failed = true,
                    _ => {}
                }
            }
        }
    }
    assert!(saw_exited, "expected EngineExited event");
    assert!(saw_failed, "expected Failed/EngineCrashed event");
    assert!(!state_path.exists());
    assert!(!session_dir.join("config.json").exists());

    let _ = tx.send(());
    handle.await.unwrap();
}

#[tokio::test]
async fn helper_restart_with_stale_state_cleans_up_before_first_command() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = fake_engine_bin();
    let conf = write_helper_toml(tmp.path(), &engine);
    let uid = vpnc_core::paths::current_uid();
    let users = write_allowed_users(tmp.path(), &[uid]);
    let sock = tmp.path().join("run/helper.sock");
    let state_path = tmp.path().join("run/state.json");
    let session_dir = tmp.path().join("run/session");
    fs::create_dir_all(state_path.parent().unwrap()).unwrap();
    fs::create_dir_all(&session_dir).unwrap();

    let stale_cfg = session_dir.join("config.json");
    fs::write(&stale_cfg, "{}").unwrap();
    let stale_state = HelperStateFile {
        pid: 999_999,
        start_time_ticks: 12345,
        engine_path: engine.display().to_string(),
        tun_name: "vpnc0".into(),
        snapshot: NetworkSnapshot::default(),
        owner_uid: uid,
        session_id: "stale-sess".into(),
        config_path: stale_cfg.display().to_string(),
    };
    fs::write(&state_path, serde_json::to_string(&stale_state).unwrap()).unwrap();

    let guard = Arc::new(FakeNetworkGuard::new());
    guard.dirty.store(true, Ordering::SeqCst);

    let cfg = HelperDaemonConfig {
        socket_path: sock.clone(),
        allowed_users_path: users,
        config_path: conf,
        state_path: state_path.clone(),
        session_dir: session_dir.clone(),
        require_root_engine_owner: false,
        check_tun_ready: false,
        peer_uid_fn: Arc::new(vpnc_helper::default_peer_uid),
        network_guard: guard.clone(),
    };
    let server = HelperServer::bind_and_init(cfg).await.unwrap();

    // Cleanup ran BEFORE accepting any commands
    assert!(guard.cleanup_stale_calls.load(Ordering::SeqCst) >= 1);
    assert!(!guard.dirty.load(Ordering::SeqCst));
    assert!(!state_path.exists());
    assert!(!stale_cfg.exists());

    let (tx, rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        server
            .run(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });

    let client = HelperClient::new(sock);
    assert_eq!(
        client.status().await.unwrap(),
        HelperResponse::Status {
            state: HelperTunnelState::Idle,
            profile_id: None,
            session_id: None,
            owner_uid: None,
            probe_port: None,
            since: None,
            tun_name: None,
        }
    );

    let _ = tx.send(());
    handle.await.unwrap();
}
