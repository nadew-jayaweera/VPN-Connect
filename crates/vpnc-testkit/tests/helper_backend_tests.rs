#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use vpnc_core::conn::backend::HelperBackend;
use vpnc_core::conn::manager::{ConnectionManager, ManagerOptions};
use vpnc_core::error::ErrorCode;
use vpnc_core::helper_proto::{helper_status, HelperClient, HelperRequest, HelperStatus};
use vpnc_core::profile::{ImportSource, ProfileRepo, ProfileSpec, Protocol, Security, Transport};
use vpnc_core::store::{Store, DB_FILE_NAME};
use vpnc_core::{Clock, ConnectionMode, ConnectionState, IdGen, SystemClock, UuidGen};
use vpnc_helper::installer::{
    add_user, install, remove_user, uninstall, InstallOptions, ALLOWED_USERS_REL, HELPER_TOML_REL,
    SYSTEMD_SERVICE_REL, SYSTEMD_UNIT_CONTENT,
};
use vpnc_helper::{HelperDaemonConfig, HelperServer, HelperStateFile};
use vpnc_testkit::{AlwaysOkVerifier, FakeNetworkGuard};

fn fake_engine_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fake-engine"))
}

fn make_spec(name: &str, host: &str) -> ProfileSpec {
    ProfileSpec {
        name: name.to_string(),
        protocol: Protocol::Trojan,
        host: host.to_string(),
        port: 443,
        user_id: None,
        password: Some("tun-pw-secret".into()),
        ss_method: None,
        vmess_security: None,
        flow: None,
        transport: Transport::Tcp,
        transport_host: None,
        transport_path: None,
        grpc_service_name: None,
        security: Security::Tls,
        sni: Some(host.to_string()),
        alpn: None,
        fingerprint: None,
        allow_insecure: false,
        reality_public_key: None,
        reality_short_id: None,
    }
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

#[tokio::test]
async fn installer_fixture_idempotency_privilege_and_uninstall() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let engine = fake_engine_bin();

    // Non-root caller gets PRIVILEGE_REQUIRED
    let err = install(&InstallOptions {
        user_uid: 1000,
        engine_path: engine.clone(),
        root: root.clone(),
        caller_uid: 1000,
        require_root_engine_owner: false,
    })
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::PrivilegeRequired);

    // Root caller installs byte-for-byte fixtures
    let opts = InstallOptions {
        user_uid: 1000,
        engine_path: engine.clone(),
        root: root.clone(),
        caller_uid: 0,
        require_root_engine_owner: false,
    };
    install(&opts).unwrap();

    let toml_actual = fs::read_to_string(root.join(HELPER_TOML_REL)).unwrap();
    let users_actual = fs::read_to_string(root.join(ALLOWED_USERS_REL)).unwrap();
    let unit_actual = fs::read_to_string(root.join(SYSTEMD_SERVICE_REL)).unwrap();

    assert_eq!(
        toml_actual,
        format!("engine_path = \"{}\"\n", engine.display())
    );
    assert_eq!(users_actual, "1000\n");
    assert_eq!(unit_actual, SYSTEMD_UNIT_CONTENT);

    // Second run is idempotent (changes nothing)
    let mtime_before = fs::metadata(root.join(SYSTEMD_SERVICE_REL))
        .unwrap()
        .modified()
        .unwrap();
    std::thread::sleep(Duration::from_millis(20));
    install(&opts).unwrap();
    let mtime_after = fs::metadata(root.join(SYSTEMD_SERVICE_REL))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(mtime_before, mtime_after);

    // add-user / remove-user
    add_user(1001, &root, 0).unwrap();
    assert_eq!(
        fs::read_to_string(root.join(ALLOWED_USERS_REL)).unwrap(),
        "1000\n1001\n"
    );
    remove_user(1001, &root, 0).unwrap();
    assert_eq!(
        fs::read_to_string(root.join(ALLOWED_USERS_REL)).unwrap(),
        "1000\n"
    );

    // Non-root uninstall fails with PRIVILEGE_REQUIRED
    let err_u = uninstall(&root, 1000).await.unwrap_err();
    assert_eq!(err_u.code, ErrorCode::PrivilegeRequired);

    // Root uninstall removes created files
    uninstall(&root, 0).await.unwrap();
    assert!(!root.join(HELPER_TOML_REL).exists());
    assert!(!root.join(ALLOWED_USERS_REL).exists());
    assert!(!root.join(SYSTEMD_SERVICE_REL).exists());
}

#[tokio::test]
async fn helper_status_returns_all_four_variants() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = fake_engine_bin();
    let conf = write_helper_toml(tmp.path(), &engine);
    let users = write_allowed_users(tmp.path(), &[1000]);
    let sock = tmp.path().join("run/helper.sock");

    let client = HelperClient::new(sock.clone())
        .with_timeouts(Duration::from_millis(100), Duration::from_millis(100));

    // 1. NotInstalled (socket absent)
    assert_eq!(helper_status(&client).await, HelperStatus::NotInstalled);

    // 2. Unreachable (socket exists, nobody listening)
    fs::create_dir_all(sock.parent().unwrap()).unwrap();
    {
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    }
    assert_eq!(helper_status(&client).await, HelperStatus::Unreachable);

    // 3. Installed & 4. Unauthorized
    let injected_uid = Arc::new(AtomicU32::new(1000));
    let uid_reader = Arc::clone(&injected_uid);
    let cfg = HelperDaemonConfig {
        socket_path: sock.clone(),
        allowed_users_path: users,
        config_path: conf,
        state_path: tmp.path().join("run/state.json"),
        session_dir: tmp.path().join("run/session"),
        require_root_engine_owner: false,
        check_tun_ready: false,
        peer_uid_fn: Arc::new(move |_| Ok(uid_reader.load(Ordering::Acquire))),
        network_guard: Arc::new(FakeNetworkGuard::new()),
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

    assert_eq!(helper_status(&client).await, HelperStatus::Installed);

    injected_uid.store(2000, Ordering::Release);
    assert_eq!(helper_status(&client).await, HelperStatus::Unauthorized);

    let _ = tx.send(());
    handle.await.unwrap();
}

#[tokio::test]
async fn missing_unauthorized_and_unreachable_helper_give_typed_errors_on_connect() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let id_gen: Arc<dyn IdGen> = Arc::new(UuidGen);
    let prof = ProfileRepo::new(&store, clock.as_ref(), id_gen.as_ref())
        .create(&make_spec("P", "p.example.com"), ImportSource::Manual)
        .unwrap();

    let engine = fake_engine_bin();
    let sock = tmp.path().join("run/helper.sock");
    let client = HelperClient::new(sock.clone())
        .with_timeouts(Duration::from_millis(100), Duration::from_millis(100));

    // 1. Missing helper -> HELPER_NOT_INSTALLED
    let backend = Arc::new(HelperBackend::new(
        client.clone(),
        Some(engine.clone()),
        tmp.path().join("data"),
    ));
    let mgr = ConnectionManager::spawn(
        Arc::clone(&store),
        backend,
        Arc::new(AlwaysOkVerifier),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        ManagerOptions::default(),
    );
    let err = mgr.connect(&prof.id, "r1").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::HelperNotInstalled);
    assert_eq!(mgr.status().state, ConnectionState::Failed);
    mgr.shutdown().await.unwrap();

    // 2. Unreachable helper -> HELPER_UNREACHABLE
    fs::create_dir_all(sock.parent().unwrap()).unwrap();
    {
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    }
    let backend2 = Arc::new(HelperBackend::new(
        client.clone(),
        Some(engine.clone()),
        tmp.path().join("data2"),
    ));
    let mgr2 = ConnectionManager::spawn(
        Arc::clone(&store),
        backend2,
        Arc::new(AlwaysOkVerifier),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        ManagerOptions::default(),
    );
    let err = mgr2.connect(&prof.id, "r2").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::HelperUnreachable);
    assert_eq!(mgr2.status().state, ConnectionState::Failed);
    mgr2.shutdown().await.unwrap();

    // 3. Unauthorized uid -> HELPER_UNAUTHORIZED
    let conf = write_helper_toml(tmp.path(), &engine);
    let users = write_allowed_users(tmp.path(), &[1000]);
    let cfg = HelperDaemonConfig {
        socket_path: sock.clone(),
        allowed_users_path: users,
        config_path: conf,
        state_path: tmp.path().join("run/state.json"),
        session_dir: tmp.path().join("run/session"),
        require_root_engine_owner: false,
        check_tun_ready: false,
        peer_uid_fn: Arc::new(|_| Ok(2000)),
        network_guard: Arc::new(FakeNetworkGuard::new()),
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

    let backend3 = Arc::new(HelperBackend::new(
        client,
        Some(engine),
        tmp.path().join("data3"),
    ));
    let mgr3 = ConnectionManager::spawn(
        Arc::clone(&store),
        backend3,
        Arc::new(AlwaysOkVerifier),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        ManagerOptions::default(),
    );
    let err = mgr3.connect(&prof.id, "r3").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::HelperUnauthorized);
    assert_eq!(mgr3.status().state, ConnectionState::Failed);
    mgr3.shutdown().await.unwrap();

    let _ = tx.send(());
    handle.await.unwrap();
}

#[tokio::test]
async fn attach_adopts_owned_active_tunnel_and_ignores_other_uid() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = fake_engine_bin();
    let conf = write_helper_toml(tmp.path(), &engine);
    let users = write_allowed_users(tmp.path(), &[1000, 1001]);
    let sock = tmp.path().join("run/helper.sock");
    let injected_uid = Arc::new(AtomicU32::new(1000));
    let uid_reader = Arc::clone(&injected_uid);

    let cfg = HelperDaemonConfig {
        socket_path: sock.clone(),
        allowed_users_path: users,
        config_path: conf,
        state_path: tmp.path().join("run/state.json"),
        session_dir: tmp.path().join("run/session"),
        require_root_engine_owner: false,
        check_tun_ready: false,
        peer_uid_fn: Arc::new(move |_| Ok(uid_reader.load(Ordering::Acquire))),
        network_guard: Arc::new(FakeNetworkGuard::new()),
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

    let client = HelperClient::new(sock);
    client
        .request(&HelperRequest::Connect {
            spec: Box::new(make_spec("Attach", "attach.example.com")),
            probe_port: 19991,
            probe_username: "u".into(),
            probe_password: "p".into(),
            session_id: "helper-sess-42".into(),
            tun_name: None,
        })
        .await
        .unwrap();

    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let id_gen: Arc<dyn IdGen> = Arc::new(UuidGen);

    // Other uid (1001) does NOT adopt tunnel owned by 1000
    let backend_other = Arc::new(HelperBackend::new(
        client.clone(),
        Some(engine.clone()),
        tmp.path().join("data_other"),
    ));
    let mgr_other = ConnectionManager::spawn(
        Arc::clone(&store),
        backend_other,
        Arc::new(AlwaysOkVerifier),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        ManagerOptions::default(),
    );
    assert!(!mgr_other.attach(&client, 1001).await.unwrap());
    assert_eq!(mgr_other.status().state, ConnectionState::Disconnected);
    mgr_other.shutdown().await.unwrap();

    // Owner uid (1000) DOES adopt tunnel and reuses helper-reported session_id
    let backend_owner = Arc::new(HelperBackend::new(
        client.clone(),
        Some(engine),
        tmp.path().join("data_owner"),
    ));
    let mgr_owner = ConnectionManager::spawn(
        Arc::clone(&store),
        backend_owner,
        Arc::new(AlwaysOkVerifier),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        ManagerOptions::default(),
    );
    assert!(mgr_owner.attach(&client, 1000).await.unwrap());
    let st = mgr_owner.status();
    assert_eq!(st.state, ConnectionState::Connected);
    assert_eq!(st.mode, ConnectionMode::Tun);
    assert_eq!(st.session_id.as_deref(), Some("helper-sess-42"));

    // Clean disconnect
    mgr_owner.disconnect("d1").await.unwrap();
    mgr_owner.shutdown().await.unwrap();
    let _ = tx.send(());
    handle.await.unwrap();
}

#[tokio::test]
async fn tun_mode_500_sequences_across_three_seeds() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let id_gen: Arc<dyn IdGen> = Arc::new(UuidGen);
    let repo = ProfileRepo::new(&store, clock.as_ref(), id_gen.as_ref());
    let p_a = repo
        .create(&make_spec("A", "a.example.com"), ImportSource::Manual)
        .unwrap()
        .id;
    let p_b = repo
        .create(&make_spec("B", "b.example.com"), ImportSource::Manual)
        .unwrap()
        .id;

    let engine = fake_engine_bin();
    let conf = write_helper_toml(tmp.path(), &engine);
    let uid = vpnc_core::paths::current_uid();
    let users = write_allowed_users(tmp.path(), &[uid]);
    let sock = tmp.path().join("run/helper.sock");
    let state_path = tmp.path().join("run/state.json");

    let guard = Arc::new(FakeNetworkGuard::new());
    let cfg = HelperDaemonConfig {
        socket_path: sock.clone(),
        allowed_users_path: users,
        config_path: conf,
        state_path: state_path.clone(),
        session_dir: tmp.path().join("run/session"),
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

    let client = HelperClient::new(sock);
    let backend = Arc::new(HelperBackend::new(
        client,
        Some(engine),
        tmp.path().join("data"),
    ));
    let mgr = ConnectionManager::spawn(
        Arc::clone(&store),
        backend,
        Arc::new(AlwaysOkVerifier),
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        ManagerOptions {
            stop_timeout: Duration::from_secs(2),
            replay_window: Duration::from_secs(60),
            watchdog_interval: Duration::from_secs(3600),
        },
    );

    let seeds: [u64; 3] = [
        0x1111_2222_3333_4444,
        0x9999_8888_7777_6666,
        0xCAFE_BABE_1234_5678,
    ];
    for (seed_idx, seed) in seeds.iter().enumerate() {
        let mut rng = *seed;
        for step in 0..170 {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            let op = (rng >> 32) % 5;
            let req_id = format!("tun-s{seed_idx}-{step}");
            match op {
                0 => {
                    let _ = mgr.connect(&p_a, &req_id).await;
                }
                1 => {
                    let _ = mgr.connect(&p_b, &req_id).await;
                }
                2 => {
                    let _ = mgr.disconnect(&req_id).await;
                }
                3 => {
                    if mgr.status().state == ConnectionState::Connected {
                        if let Ok(raw) = fs::read_to_string(&state_path) {
                            if let Ok(st) = serde_json::from_str::<HelperStateFile>(&raw) {
                                unsafe {
                                    libc::kill(st.pid as i32, libc::SIGKILL);
                                }
                                tokio::time::sleep(Duration::from_millis(40)).await;
                            }
                        }
                    }
                }
                _ => {
                    let _ = mgr.repair().await;
                }
            }
        }
        let _ = mgr.disconnect(&format!("cleanup-{seed_idx}")).await;
        let _ = mgr.repair().await;
        assert_eq!(mgr.status().state, ConnectionState::Disconnected);
    }

    mgr.shutdown().await.unwrap();
    let _ = tx.send(());
    handle.await.unwrap();
}
