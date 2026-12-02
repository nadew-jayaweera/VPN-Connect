#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use vpnc_core::env::ENGINE_MIN_VERSION;
use vpnc_core::error::ErrorCode;
use vpnc_core::helper_proto::{
    HelperClient, HelperRequest, HelperResponse, HelperTunnelState, PROTOCOL_VERSION,
};
use vpnc_core::profile::{ProfileSpec, Protocol, Security, Transport};
use vpnc_helper::{HelperDaemonConfig, HelperServer};
use vpnc_testkit::FakeNetworkGuard;

fn make_cfg(
    dir: &Path,
    sock: PathBuf,
    users: PathBuf,
    conf: PathBuf,
    require_root: bool,
    peer_uid_fn: vpnc_helper::PeerUidFn,
) -> HelperDaemonConfig {
    HelperDaemonConfig {
        socket_path: sock,
        allowed_users_path: users,
        config_path: conf,
        state_path: dir.join("run/state.json"),
        session_dir: dir.join("run/session"),
        require_root_engine_owner: require_root,
        check_tun_ready: false,
        peer_uid_fn,
        network_guard: Arc::new(FakeNetworkGuard::new()),
    }
}

fn write_stub_engine(dir: &Path, name: &str, mode: u32) -> PathBuf {
    let p = dir.join(name);
    let script = format!("#!/bin/sh\necho \"sing-box version {ENGINE_MIN_VERSION}\"\n");
    fs::write(&p, script).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    p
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

fn sample_spec_with_canary() -> ProfileSpec {
    ProfileSpec {
        name: "CANARY_NAME_SECRET".into(),
        protocol: Protocol::Trojan,
        host: "canary-host.example.com".into(),
        port: 443,
        user_id: None,
        password: Some("CANARY_PASSWORD_998877".into()),
        ss_method: None,
        vmess_security: None,
        flow: None,
        transport: Transport::Tcp,
        transport_host: None,
        transport_path: None,
        grpc_service_name: None,
        security: Security::Tls,
        sni: Some("canary-sni.example.com".into()),
        alpn: None,
        fingerprint: None,
        allow_insecure: false,
        reality_public_key: None,
        reality_short_id: None,
    }
}

#[tokio::test]
async fn insecure_engine_path_rejected_with_engine_not_found() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = write_stub_engine(tmp.path(), "sing-box", 0o755);
    let conf = write_helper_toml(tmp.path(), &engine);
    let users = write_allowed_users(tmp.path(), &[1000]);

    // 1. Non-root owner rejected when require_root_engine_owner = true
    let cfg_wrong_owner = make_cfg(
        tmp.path(),
        tmp.path().join("run/helper.sock"),
        users.clone(),
        conf.clone(),
        true,
        Arc::new(|_| Ok(1000)),
    );
    let err = HelperServer::bind_and_init(cfg_wrong_owner)
        .await
        .err()
        .expect("must fail");
    assert_eq!(err.code, ErrorCode::EngineNotFound);

    // 2. Group/world writable rejected even when root-owner check disabled
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o777)).unwrap();
    let cfg_writable = make_cfg(
        tmp.path(),
        tmp.path().join("run/helper2.sock"),
        users.clone(),
        conf.clone(),
        false,
        Arc::new(|_| Ok(1000)),
    );
    let err = HelperServer::bind_and_init(cfg_writable)
        .await
        .err()
        .expect("must fail");
    assert_eq!(err.code, ErrorCode::EngineNotFound);

    // 3. Relative engine_path rejected
    let rel_conf = tmp.path().join("rel_helper.toml");
    fs::write(&rel_conf, "engine_path = \"relative/sing-box\"\n").unwrap();
    let cfg_rel = make_cfg(
        tmp.path(),
        tmp.path().join("run/helper3.sock"),
        users,
        rel_conf,
        false,
        Arc::new(|_| Ok(1000)),
    );
    let err = HelperServer::bind_and_init(cfg_rel)
        .await
        .err()
        .expect("must fail");
    assert_eq!(err.code, ErrorCode::EngineNotFound);
}

#[tokio::test]
async fn auth_uid_allowlist_version_mismatch_extra_fields_and_stubs() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = write_stub_engine(tmp.path(), "sing-box", 0o755);
    let conf = write_helper_toml(tmp.path(), &engine);
    let users = write_allowed_users(tmp.path(), &[1000]);
    let sock = tmp.path().join("run/helper.sock");

    let injected_uid = Arc::new(AtomicU32::new(1000));
    let uid_reader = Arc::clone(&injected_uid);

    let cfg = make_cfg(
        tmp.path(),
        sock.clone(),
        users,
        conf,
        false,
        Arc::new(move |_| Ok(uid_reader.load(Ordering::Acquire))),
    );
    let server = HelperServer::bind_and_init(cfg).await.unwrap();
    assert_eq!(server.engine_path(), engine);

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

    // Allowed uid 1000 gets Hello
    let hello = client.hello().await.unwrap();
    assert_eq!(
        hello,
        HelperResponse::Hello {
            protocol_version: PROTOCOL_VERSION,
            helper_version: vpnc_core::VERSION.to_string(),
            engine_version: ENGINE_MIN_VERSION.to_string(),
        }
    );

    // Status returns Idle
    let st = client.status().await.unwrap();
    assert_eq!(
        st,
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

    // Disconnect and Repair on Idle succeed as no-ops
    assert_eq!(
        client.request(&HelperRequest::Disconnect).await.unwrap(),
        HelperResponse::Ok
    );
    assert_eq!(
        client.request(&HelperRequest::Repair).await.unwrap(),
        HelperResponse::Ok
    );

    // Extra fields (engine_path, args) are ignored
    let spy_payload = serde_json::json!({
        "protocol_version": PROTOCOL_VERSION,
        "request_id": "spy-1",
        "command": "hello",
        "engine_path": "/tmp/attacker-engine",
        "args": ["--evil"]
    });
    let spy_resp = client
        .send_raw(&serde_json::to_vec(&spy_payload).unwrap())
        .await
        .unwrap();
    assert!(matches!(spy_resp, HelperResponse::Hello { .. }));

    // Version mismatch gives HELPER_PROTOCOL_MISMATCH
    let bad_ver = serde_json::json!({
        "protocol_version": PROTOCOL_VERSION + 99,
        "request_id": "ver-1",
        "command": "hello"
    });
    let err = client
        .send_raw(&serde_json::to_vec(&bad_ver).unwrap())
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::HelperProtocolMismatch);

    // Non-allowed uid 2000 gets HELPER_UNAUTHORIZED for every command
    injected_uid.store(2000, Ordering::Release);
    for req in [
        HelperRequest::Hello,
        HelperRequest::Status,
        HelperRequest::Connect {
            spec: Box::new(sample_spec_with_canary()),
            probe_port: 1234,
            probe_username: "u".into(),
            probe_password: "p".into(),
            session_id: "sess-1".into(),
            tun_name: None,
        },
        HelperRequest::Disconnect,
        HelperRequest::Repair,
        HelperRequest::Subscribe,
    ] {
        let err = client.request(&req).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::HelperUnauthorized);
    }

    // Root uid 0 is always allowed
    injected_uid.store(0, Ordering::Release);
    assert!(client.hello().await.is_ok());

    let _ = tx.send(());
    handle.await.unwrap();
}

#[tokio::test]
async fn survives_100_malformed_clients_and_50_concurrent_hellos() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = write_stub_engine(tmp.path(), "sing-box", 0o755);
    let conf = write_helper_toml(tmp.path(), &engine);
    let uid = vpnc_core::paths::current_uid();
    let users = write_allowed_users(tmp.path(), &[uid]);
    let sock = tmp.path().join("run/helper.sock");

    let cfg = make_cfg(
        tmp.path(),
        sock.clone(),
        users,
        conf,
        false,
        Arc::new(vpnc_helper::default_peer_uid),
    );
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

    // 100 malformed clients
    for i in 0..100 {
        let mut s = UnixStream::connect(&sock).await.unwrap();
        match i % 4 {
            0 => {
                // Immediate close
                drop(s);
            }
            1 => {
                // Truncated header
                let _ = s.write_all(&[0, 0]).await;
            }
            2 => {
                // Oversize length header (2 MiB)
                let _ = s.write_all(&(2 * 1024 * 1024u32).to_be_bytes()).await;
            }
            _ => {
                // Valid length, garbage JSON
                let garbage = b"{not valid json";
                let _ = s.write_all(&(garbage.len() as u32).to_be_bytes()).await;
                let _ = s.write_all(garbage).await;
            }
        }
    }

    // 50 concurrent Hello calls
    let mut futs = Vec::new();
    for _ in 0..50 {
        let c = HelperClient::new(sock.clone());
        futs.push(tokio::spawn(async move { c.hello().await }));
    }
    for f in futs {
        let res = f.await.unwrap().unwrap();
        assert!(matches!(res, HelperResponse::Hello { .. }));
    }

    let _ = tx.send(());
    handle.await.unwrap();
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn dev_daemon_canary_secrets_absent_from_logs() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = write_stub_engine(tmp.path(), "sing-box", 0o755);
    let conf = write_helper_toml(tmp.path(), &engine);
    let uid = vpnc_core::paths::current_uid();
    let users = write_allowed_users(tmp.path(), &[uid]);
    let sock = tmp.path().join("run/dev-helper.sock");

    let bin = env!("CARGO_BIN_EXE_vpnconnecthelper");
    let mut child = Command::new(bin)
        .args([
            "--dev",
            "--socket",
            sock.to_str().unwrap(),
            "--allowed-users",
            users.to_str().unwrap(),
            "--config",
            conf.to_str().unwrap(),
        ])
        .env("RUST_LOG", "debug")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait for socket to appear
    for _ in 0..40 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(sock.exists(), "dev helper socket did not appear");

    let client = HelperClient::new(sock);
    assert!(client.hello().await.is_ok());

    let err = client
        .request(&HelperRequest::Connect {
            spec: Box::new(sample_spec_with_canary()),
            probe_port: 1080,
            probe_username: "CANARY_PROBE_USER".into(),
            probe_password: "CANARY_PROBE_PASSWORD".into(),
            session_id: "sess-canary".into(),
            tun_name: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::EngineStartFailed);

    let _ = child.kill();
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let combined = format!("{stdout}\n{stderr}");

    for secret in [
        "CANARY_PASSWORD_998877",
        "canary-host.example.com",
        "canary-sni.example.com",
        "CANARY_PROBE_PASSWORD",
    ] {
        assert!(
            !combined.contains(secret),
            "helper logs leaked secret {secret}: {combined}"
        );
    }
}
