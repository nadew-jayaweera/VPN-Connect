use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

use vpnc_core::engine::config::{
    build, remove_config, write_config, BuildOptions, DEFAULT_TUN_NAME,
};
use vpnc_core::error::ErrorCode;
use vpnc_core::profile::{ProfileSpec, Protocol, Security, Transport};
use vpnc_core::ConnectionMode;

fn base_opts(mode: ConnectionMode) -> BuildOptions {
    BuildOptions {
        mode,
        proxy_port: 2080,
        probe_port: 19080,
        probe_username: "probe_user_1".into(),
        probe_password: "probe_secret_password_99".into(),
        tun_name: DEFAULT_TUN_NAME.into(),
    }
}

fn golden_cases() -> Vec<(&'static str, ProfileSpec)> {
    vec![
        (
            "vless_reality_vision",
            ProfileSpec {
                name: "VLESS Reality".into(),
                protocol: Protocol::Vless,
                host: "vless.example.com".into(),
                port: 443,
                user_id: Some("550e8400-e29b-41d4-a716-446655440001".into()),
                password: None,
                ss_method: None,
                vmess_security: None,
                flow: Some("xtls-rprx-vision".into()),
                transport: Transport::Tcp,
                transport_host: None,
                transport_path: None,
                grpc_service_name: None,
                security: Security::Reality,
                sni: Some("www.microsoft.com".into()),
                alpn: None,
                fingerprint: Some("chrome".into()),
                allow_insecure: false,
                reality_public_key: Some("a".repeat(43)),
                reality_short_id: Some("01ab".into()),
            },
        ),
        (
            "vless_ws_tls",
            ProfileSpec {
                name: "VLESS WS TLS".into(),
                protocol: Protocol::Vless,
                host: "ws.example.com".into(),
                port: 8443,
                user_id: Some("550e8400-e29b-41d4-a716-446655440002".into()),
                password: None,
                ss_method: None,
                vmess_security: None,
                flow: None,
                transport: Transport::Ws,
                transport_host: Some("cdn.example.com".into()),
                transport_path: Some("/ws".into()),
                grpc_service_name: None,
                security: Security::Tls,
                sni: Some("cdn.example.com".into()),
                alpn: Some("h2,http/1.1".into()),
                fingerprint: Some("firefox".into()),
                allow_insecure: false,
                reality_public_key: None,
                reality_short_id: None,
            },
        ),
        (
            "vless_grpc_tls",
            ProfileSpec {
                name: "VLESS gRPC".into(),
                protocol: Protocol::Vless,
                host: "grpc.example.com".into(),
                port: 443,
                user_id: Some("550e8400-e29b-41d4-a716-446655440003".into()),
                password: None,
                ss_method: None,
                vmess_security: None,
                flow: None,
                transport: Transport::Grpc,
                transport_host: None,
                transport_path: None,
                grpc_service_name: Some("gunSvc".into()),
                security: Security::Tls,
                sni: Some("grpc.example.com".into()),
                alpn: None,
                fingerprint: None,
                allow_insecure: false,
                reality_public_key: None,
                reality_short_id: None,
            },
        ),
        (
            "vless_httpupgrade_none",
            ProfileSpec {
                name: "VLESS HUP".into(),
                protocol: Protocol::Vless,
                host: "198.51.100.10".into(),
                port: 80,
                user_id: Some("550e8400-e29b-41d4-a716-446655440004".into()),
                password: None,
                ss_method: None,
                vmess_security: None,
                flow: None,
                transport: Transport::HttpUpgrade,
                transport_host: Some("hup.example.com".into()),
                transport_path: Some("/hup".into()),
                grpc_service_name: None,
                security: Security::None,
                sni: None,
                alpn: None,
                fingerprint: None,
                allow_insecure: false,
                reality_public_key: None,
                reality_short_id: None,
            },
        ),
        (
            "vmess_tcp_none",
            ProfileSpec {
                name: "VMess TCP".into(),
                protocol: Protocol::Vmess,
                host: "vm1.example.com".into(),
                port: 10086,
                user_id: Some("550e8400-e29b-41d4-a716-446655440005".into()),
                password: None,
                ss_method: None,
                vmess_security: Some("auto".into()),
                flow: None,
                transport: Transport::Tcp,
                transport_host: None,
                transport_path: None,
                grpc_service_name: None,
                security: Security::None,
                sni: None,
                alpn: None,
                fingerprint: None,
                allow_insecure: false,
                reality_public_key: None,
                reality_short_id: None,
            },
        ),
        (
            "vmess_ws_tls",
            ProfileSpec {
                name: "VMess WS TLS".into(),
                protocol: Protocol::Vmess,
                host: "vm2.example.com".into(),
                port: 443,
                user_id: Some("550e8400-e29b-41d4-a716-446655440006".into()),
                password: None,
                ss_method: None,
                vmess_security: Some("aes-128-gcm".into()),
                flow: None,
                transport: Transport::Ws,
                transport_host: Some("vm2.example.com".into()),
                transport_path: Some("/vmws".into()),
                grpc_service_name: None,
                security: Security::Tls,
                sni: Some("vm2.example.com".into()),
                alpn: None,
                fingerprint: Some("chrome".into()),
                allow_insecure: false,
                reality_public_key: None,
                reality_short_id: None,
            },
        ),
        (
            "trojan_tcp_tls",
            ProfileSpec {
                name: "Trojan TLS".into(),
                protocol: Protocol::Trojan,
                host: "tj.example.com".into(),
                port: 443,
                user_id: None,
                password: Some("trojan-secret-pw".into()),
                ss_method: None,
                vmess_security: None,
                flow: None,
                transport: Transport::Tcp,
                transport_host: None,
                transport_path: None,
                grpc_service_name: None,
                security: Security::Tls,
                sni: Some("tj.example.com".into()),
                alpn: Some("h2".into()),
                fingerprint: None,
                allow_insecure: false,
                reality_public_key: None,
                reality_short_id: None,
            },
        ),
        (
            "shadowsocks_2022",
            ProfileSpec {
                name: "SS 2022".into(),
                protocol: Protocol::Shadowsocks,
                host: "ss.example.com".into(),
                port: 8388,
                user_id: None,
                password: Some("AAAAAAAAAAAAAAAAAAAAAA==".into()),
                ss_method: Some("2022-blake3-aes-128-gcm".into()),
                vmess_security: None,
                flow: None,
                transport: Transport::Tcp,
                transport_host: None,
                transport_path: None,
                grpc_service_name: None,
                security: Security::None,
                sni: None,
                alpn: None,
                fingerprint: None,
                allow_insecure: false,
                reality_public_key: None,
                reality_short_id: None,
            },
        ),
    ]
}

fn goldens_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join("engine_configs")
}

#[test]
fn golden_configs_match_and_satisfy_invariants() {
    let dir = goldens_dir();
    let update = std::env::var("VPNC_UPDATE_GOLDENS").ok().as_deref() == Some("1");
    if update {
        fs::create_dir_all(&dir).unwrap();
    }

    let mut count = 0usize;
    for (name, spec) in golden_cases() {
        for mode in [ConnectionMode::Tun, ConnectionMode::Proxy] {
            let opts = base_opts(mode);
            let cfg = build(&spec, &opts).unwrap();
            let rendered = cfg.to_json_string().unwrap();

            let golden_path = dir.join(format!("{name}_{}.json", mode.as_str()));
            if update {
                fs::write(&golden_path, format!("{rendered}\n")).unwrap();
            } else {
                let expected = fs::read_to_string(&golden_path)
                    .unwrap_or_else(|e| panic!("missing golden {}: {e}", golden_path.display()));
                assert_eq!(
                    rendered.trim_end(),
                    expected.trim_end(),
                    "golden mismatch for {}",
                    golden_path.display()
                );
            }

            let val: &Value = cfg.as_value();
            let inbounds = val["inbounds"].as_array().unwrap();
            let probe = inbounds
                .iter()
                .find(|i| i["tag"] == "probe")
                .expect("probe inbound required");
            assert_eq!(probe["listen"], "127.0.0.1");
            assert!(!probe["users"].as_array().unwrap().is_empty());

            for ib in inbounds {
                if let Some(listen) = ib.get("listen").and_then(Value::as_str) {
                    assert_ne!(listen, "0.0.0.0");
                    assert_ne!(listen, "::");
                }
            }

            match mode {
                ConnectionMode::Tun => {
                    let tun = inbounds
                        .iter()
                        .find(|i| i["tag"] == "vpnc0")
                        .expect("vpnc0 inbound required");
                    let addrs = tun["address"].as_array().unwrap();
                    assert!(addrs.iter().any(|a| a.as_str().unwrap().contains(':')));

                    let rules = val["route"]["rules"].as_array().unwrap();
                    assert!(rules.iter().any(|r| {
                        r["outbound"] == "direct"
                            && r["ip_cidr"]
                                .as_array()
                                .is_some_and(|c| c.iter().any(|x| x == "10.0.0.0/8"))
                    }));
                }
                ConnectionMode::Proxy => {
                    let user = inbounds
                        .iter()
                        .find(|i| i["tag"] == "user")
                        .expect("user inbound required");
                    assert_eq!(user["listen"], "127.0.0.1");
                    assert_eq!(user["listen_port"], 2080);
                    assert!(user.get("users").is_none());
                }
            }

            count += 1;
        }
    }
    assert!(count >= 12);
}

#[test]
fn sing_box_check_validates_all_goldens() {
    let dir = goldens_dir();
    let check_cmd = Command::new("sing-box").arg("version").output();
    if check_cmd.is_err() {
        eprintln!("SKIP: sing-box not installed in PATH");
        return;
    }

    let entries: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
        .collect();
    assert!(entries.len() >= 12);

    for path in entries {
        let out = Command::new("sing-box")
            .args(["check", "-c"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sing-box check failed for {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn write_config_sets_0600_and_remove_config_deletes() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, spec) = golden_cases().into_iter().next().unwrap();
    let cfg = build(&spec, &base_opts(ConnectionMode::Proxy)).unwrap();

    let path = write_config(tmp.path(), &cfg).unwrap();
    assert!(path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    remove_config(&path).unwrap();
    assert!(!path.exists());
    // Idempotent when already removed.
    remove_config(&path).unwrap();
}

#[test]
fn debug_hides_secrets() {
    let opts = base_opts(ConnectionMode::Proxy);
    let (_, spec) = golden_cases()
        .into_iter()
        .find(|(n, _)| *n == "trojan_tcp_tls")
        .unwrap();
    let cfg = build(&spec, &opts).unwrap();
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("trojan-secret-pw"));
    assert!(!dbg.contains(&opts.probe_password));

    let (_, vless_spec) = golden_cases()
        .into_iter()
        .find(|(n, _)| *n == "vless_reality_vision")
        .unwrap();
    let cfg2 = build(&vless_spec, &opts).unwrap();
    let dbg2 = format!("{cfg2:?}");
    assert!(!dbg2.contains("550e8400-e29b-41d4-a716-446655440001"));
    assert!(!dbg2.contains(&opts.probe_password));
}

#[test]
fn unsupported_combinations_return_engine_config_invalid() {
    let (_, mut ss_spec) = golden_cases()
        .into_iter()
        .find(|(n, _)| *n == "shadowsocks_2022")
        .unwrap();
    ss_spec.transport = Transport::Ws;
    let err = build(&ss_spec, &base_opts(ConnectionMode::Proxy)).unwrap_err();
    assert_eq!(err.code, ErrorCode::EngineConfigInvalid);
    assert!(err.params.get("reason").is_some_and(|r| !r.is_empty()));

    let (_, mut vmess_spec) = golden_cases()
        .into_iter()
        .find(|(n, _)| *n == "vmess_tcp_none")
        .unwrap();
    vmess_spec.security = Security::Reality;
    let err2 = build(&vmess_spec, &base_opts(ConnectionMode::Proxy)).unwrap_err();
    assert_eq!(err2.code, ErrorCode::EngineConfigInvalid);
    assert!(err2.params.get("reason").is_some_and(|r| !r.is_empty()));
}
