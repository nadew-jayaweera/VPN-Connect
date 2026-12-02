#![cfg(all(unix, feature = "root-tests"))]

use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use vpnc_core::helper_proto::{HelperClient, HelperRequest, HelperResponse};
use vpnc_core::netguard::{LinuxNetworkGuard, NetworkGuard};
use vpnc_core::paths::current_uid;
use vpnc_core::profile::{ProfileSpec, Protocol, Security, Transport};
use vpnc_helper::{HelperDaemonConfig, HelperServer, HelperStateFile};

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn find_sing_box() -> Option<PathBuf> {
    for p in [
        "/usr/lib/vpnconnect/sing-box",
        "/usr/bin/sing-box",
        "/usr/local/bin/sing-box",
    ] {
        let path = PathBuf::from(p);
        if path.exists() {
            return Some(path);
        }
    }
    None
}

fn sample_spec() -> ProfileSpec {
    ProfileSpec {
        name: "Root NS Test".into(),
        protocol: Protocol::Trojan,
        host: "127.0.0.1".into(),
        port: 443,
        user_id: None,
        password: Some("root-ns-pw".into()),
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

#[test]
fn root_netns_sigkill_recovery_and_20_cycles() {
    if current_uid() != 0 {
        eprintln!(
            "SKIPPED root_netns_sigkill_recovery_and_20_cycles: requires root (CAP_NET_ADMIN)"
        );
        return;
    }
    let Some(engine) = find_sing_box() else {
        eprintln!("SKIPPED root_netns_sigkill_recovery_and_20_cycles: sing-box not installed");
        return;
    };

    // Enter a fresh network namespace before starting Tokio so all worker/blocking threads inherit it.
    let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    assert_eq!(rc, 0, "unshare(CLONE_NEWNET) failed");
    let _ = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status();
    let _ = Command::new("ip")
        .args(["link", "add", "dummy0", "type", "dummy"])
        .status();
    let _ = Command::new("ip")
        .args(["addr", "add", "10.200.0.2/24", "dev", "dummy0"])
        .status();
    let _ = Command::new("ip")
        .args(["link", "set", "dummy0", "up"])
        .status();
    let _ = Command::new("ip")
        .args([
            "route",
            "add",
            "default",
            "via",
            "10.200.0.1",
            "dev",
            "dummy0",
        ])
        .status();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let tmp = tempfile::tempdir().unwrap();
        let conf = tmp.path().join("helper.toml");
        fs::write(&conf, format!("engine_path = \"{}\"\n", engine.display())).unwrap();
        let users = tmp.path().join("allowed_users");
        fs::write(&users, "0\n").unwrap();
        let sock = tmp.path().join("run/helper.sock");
        let state_path = tmp.path().join("run/state.json");
        let session_dir = tmp.path().join("run/session");

        let guard = Arc::new(LinuxNetworkGuard::default());
        let baseline = guard.snapshot().await.unwrap();

        // 1. Connect, SIGKILL engine, restart helper -> diff empty and vpnc0 gone
        let cfg = HelperDaemonConfig {
            socket_path: sock.clone(),
            allowed_users_path: users.clone(),
            config_path: conf.clone(),
            state_path: state_path.clone(),
            session_dir: session_dir.clone(),
            require_root_engine_owner: true,
            check_tun_ready: true,
            peer_uid_fn: Arc::new(vpnc_helper::default_peer_uid),
            network_guard: guard.clone(),
        };
        let server = HelperServer::bind_and_init(cfg.clone()).await.unwrap();
        let (tx, rx) = oneshot::channel();
        let handle = tokio::spawn(async move {
            let _ = server
                .run(async {
                    let _ = rx.await;
                })
                .await;
        });

        let client = HelperClient::new(sock.clone());
        client
            .request(&HelperRequest::Connect {
                spec: Box::new(sample_spec()),
                probe_port: free_port(),
                probe_username: "u".into(),
                probe_password: "p".into(),
                session_id: "ns-kill".into(),
                tun_name: None,
            })
            .await
            .unwrap();

        let st: HelperStateFile =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        unsafe {
            libc::kill(st.pid as i32, libc::SIGKILL);
        }
        let _ = tx.send(());
        handle.abort();
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Restart helper -> cleans up stale state & network
        let server2 = HelperServer::bind_and_init(cfg).await.unwrap();
        let diffs = guard.diff(&baseline).await.unwrap();
        assert!(
            diffs.is_empty(),
            "expected empty diff after restart: {diffs:?}"
        );
        let vpnc0_exists = Command::new("ip")
            .args(["link", "show", "dev", "vpnc0"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(!vpnc0_exists, "vpnc0 must be gone after restart");

        // 2. Twenty consecutive connect/disconnect cycles
        let (tx2, rx2) = oneshot::channel();
        let handle2 = tokio::spawn(async move {
            server2
                .run(async {
                    let _ = rx2.await;
                })
                .await
                .unwrap();
        });

        for i in 0..20 {
            let resp = client
                .request(&HelperRequest::Connect {
                    spec: Box::new(sample_spec()),
                    probe_port: free_port(),
                    probe_username: "u".into(),
                    probe_password: "p".into(),
                    session_id: format!("cycle-{i}"),
                    tun_name: None,
                })
                .await
                .unwrap();
            assert!(matches!(resp, HelperResponse::Connected { .. }));
            assert_eq!(
                client.request(&HelperRequest::Disconnect).await.unwrap(),
                HelperResponse::Ok
            );
            let cycle_diffs = guard.diff(&baseline).await.unwrap();
            assert!(
                cycle_diffs.is_empty(),
                "cycle {i} left dirty diff: {cycle_diffs:?}"
            );
        }

        let _ = tx2.send(());
        handle2.await.unwrap();
        let _ = Stdio::null();
    });
}
