use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::error::{AppError, ErrorCode};
use crate::paths::ensure_dir_0700;
use crate::profile::{self, ProfileSpec, Protocol, Security, Transport};
use crate::state::ConnectionMode;

pub const DEFAULT_TUN_NAME: &str = "vpnc0";
pub const CONFIG_FILE_NAME: &str = "sing-box-config.json";

#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub mode: ConnectionMode,
    pub proxy_port: u16,
    pub probe_port: u16,
    pub probe_username: String,
    pub probe_password: String,
    pub tun_name: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct EngineConfig {
    value: Value,
    mode: ConnectionMode,
    protocol: Protocol,
}

impl EngineConfig {
    pub fn as_value(&self) -> &Value {
        &self.value
    }

    pub fn to_json_string(&self) -> Result<String, AppError> {
        Ok(serde_json::to_string_pretty(&self.value)?)
    }
}

impl fmt::Debug for EngineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineConfig")
            .field("mode", &self.mode.as_str())
            .field("protocol", &self.protocol.as_str())
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

fn config_invalid(reason: &str) -> AppError {
    AppError::new(ErrorCode::EngineConfigInvalid).with_param("reason", reason)
}

pub fn build(spec: &ProfileSpec, opts: &BuildOptions) -> Result<EngineConfig, AppError> {
    if let Err(err) = profile::validate(spec) {
        let reason = err
            .params
            .get("reason")
            .cloned()
            .unwrap_or_else(|| "invalid profile".to_string());
        return Err(config_invalid(&reason));
    }

    validate_options(opts)?;
    validate_combinations(spec)?;

    let inbounds = build_inbounds(opts);
    let proxy_outbound = build_proxy_outbound(spec)?;
    let outbounds = json!([
        proxy_outbound,
        {
            "type": "direct",
            "tag": "direct"
        }
    ]);
    let dns = build_dns(spec);
    let route = build_route();

    let value = json!({
        "log": {
            "level": "warn"
        },
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route
    });

    Ok(EngineConfig {
        value,
        mode: opts.mode,
        protocol: spec.protocol,
    })
}

fn validate_options(opts: &BuildOptions) -> Result<(), AppError> {
    if opts.probe_port == 0 {
        return Err(config_invalid("probe_port must be 1..65535"));
    }
    if opts.probe_username.is_empty() || opts.probe_password.is_empty() {
        return Err(config_invalid("probe credentials must not be empty"));
    }
    match opts.mode {
        ConnectionMode::Proxy => {
            if !(1024..=65535).contains(&opts.proxy_port) {
                return Err(config_invalid("proxy_port must be 1024..65535"));
            }
            if opts.proxy_port == opts.probe_port {
                return Err(config_invalid("proxy_port must differ from probe_port"));
            }
        }
        ConnectionMode::Tun => {
            if opts.tun_name.is_empty() {
                return Err(config_invalid("tun_name must not be empty"));
            }
        }
    }
    Ok(())
}

fn validate_combinations(spec: &ProfileSpec) -> Result<(), AppError> {
    if spec.protocol == Protocol::Shadowsocks
        && (spec.transport != Transport::Tcp || spec.security != Security::None)
    {
        return Err(config_invalid(
            "shadowsocks only supports tcp transport with security none",
        ));
    }
    if spec.protocol == Protocol::Vmess && spec.security == Security::Reality {
        return Err(config_invalid("vmess does not support reality security"));
    }
    Ok(())
}

fn build_inbounds(opts: &BuildOptions) -> Value {
    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "probe",
        "listen": "127.0.0.1",
        "listen_port": opts.probe_port,
        "users": [
            {
                "username": opts.probe_username,
                "password": opts.probe_password
            }
        ]
    })];

    match opts.mode {
        ConnectionMode::Proxy => {
            inbounds.push(json!({
                "type": "mixed",
                "tag": "user",
                "listen": "127.0.0.1",
                "listen_port": opts.proxy_port
            }));
        }
        ConnectionMode::Tun => {
            inbounds.push(json!({
                "type": "tun",
                "tag": "vpnc0",
                "interface_name": opts.tun_name,
                "address": [
                    "172.19.0.1/30",
                    "fdfe:dcba:9876::1/126"
                ],
                "auto_route": true
            }));
        }
    }

    Value::Array(inbounds)
}

fn build_proxy_outbound(spec: &ProfileSpec) -> Result<Value, AppError> {
    let mut obj = Map::new();
    obj.insert("tag".into(), json!("proxy"));
    obj.insert("server".into(), json!(spec.host));
    obj.insert("server_port".into(), json!(spec.port));

    match spec.protocol {
        Protocol::Vless => {
            obj.insert("type".into(), json!("vless"));
            let uid = spec
                .user_id
                .as_deref()
                .ok_or_else(|| config_invalid("vless requires user_id"))?;
            obj.insert("uuid".into(), json!(uid));
            if let Some(ref flow) = spec.flow {
                obj.insert("flow".into(), json!(flow));
            }
        }
        Protocol::Vmess => {
            obj.insert("type".into(), json!("vmess"));
            let uid = spec
                .user_id
                .as_deref()
                .ok_or_else(|| config_invalid("vmess requires user_id"))?;
            obj.insert("uuid".into(), json!(uid));
            obj.insert(
                "security".into(),
                json!(spec.vmess_security.as_deref().unwrap_or("auto")),
            );
            obj.insert("alter_id".into(), json!(0));
        }
        Protocol::Trojan => {
            obj.insert("type".into(), json!("trojan"));
            let pw = spec
                .password
                .as_deref()
                .ok_or_else(|| config_invalid("trojan requires password"))?;
            obj.insert("password".into(), json!(pw));
        }
        Protocol::Shadowsocks => {
            obj.insert("type".into(), json!("shadowsocks"));
            let method = spec
                .ss_method
                .as_deref()
                .ok_or_else(|| config_invalid("shadowsocks requires ss_method"))?;
            let pw = spec
                .password
                .as_deref()
                .ok_or_else(|| config_invalid("shadowsocks requires password"))?;
            obj.insert("method".into(), json!(method));
            obj.insert("password".into(), json!(pw));
        }
    }

    if let Some(tls) = build_tls(spec) {
        obj.insert("tls".into(), tls);
    }

    if let Some(transport) = build_transport(spec) {
        obj.insert("transport".into(), transport);
    }

    Ok(Value::Object(obj))
}

fn build_tls(spec: &ProfileSpec) -> Option<Value> {
    match spec.security {
        Security::None => None,
        Security::Tls => {
            let mut tls = Map::new();
            tls.insert("enabled".into(), json!(true));
            if let Some(ref sni) = spec.sni {
                tls.insert("server_name".into(), json!(sni));
            }
            if let Some(ref alpn) = spec.alpn {
                let list: Vec<&str> = alpn
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !list.is_empty() {
                    tls.insert("alpn".into(), json!(list));
                }
            }
            if spec.allow_insecure {
                tls.insert("insecure".into(), json!(true));
            }
            if let Some(ref fp) = spec.fingerprint {
                tls.insert(
                    "utls".into(),
                    json!({
                        "enabled": true,
                        "fingerprint": fp
                    }),
                );
            }
            Some(Value::Object(tls))
        }
        Security::Reality => {
            let mut tls = Map::new();
            tls.insert("enabled".into(), json!(true));
            if let Some(ref sni) = spec.sni {
                tls.insert("server_name".into(), json!(sni));
            }
            let fp = spec.fingerprint.as_deref().unwrap_or("chrome");
            tls.insert(
                "utls".into(),
                json!({
                    "enabled": true,
                    "fingerprint": fp
                }),
            );
            tls.insert(
                "reality".into(),
                json!({
                    "enabled": true,
                    "public_key": spec.reality_public_key.as_deref().unwrap_or(""),
                    "short_id": spec.reality_short_id.as_deref().unwrap_or("")
                }),
            );
            Some(Value::Object(tls))
        }
    }
}

fn build_transport(spec: &ProfileSpec) -> Option<Value> {
    match spec.transport {
        Transport::Tcp => None,
        Transport::Ws => {
            let mut ws = Map::new();
            ws.insert("type".into(), json!("ws"));
            if let Some(ref path) = spec.transport_path {
                ws.insert("path".into(), json!(path));
            }
            if let Some(ref host) = spec.transport_host {
                ws.insert("headers".into(), json!({ "Host": host }));
            }
            Some(Value::Object(ws))
        }
        Transport::HttpUpgrade => {
            let mut hup = Map::new();
            hup.insert("type".into(), json!("httpupgrade"));
            if let Some(ref path) = spec.transport_path {
                hup.insert("path".into(), json!(path));
            }
            if let Some(ref host) = spec.transport_host {
                hup.insert("host".into(), json!(host));
            }
            Some(Value::Object(hup))
        }
        Transport::Grpc => {
            let mut grpc = Map::new();
            grpc.insert("type".into(), json!("grpc"));
            if let Some(ref svc) = spec.grpc_service_name {
                grpc.insert("service_name".into(), json!(svc));
            }
            Some(Value::Object(grpc))
        }
    }
}

fn build_dns(spec: &ProfileSpec) -> Value {
    let mut rules = Vec::new();
    if spec.host.parse::<IpAddr>().is_err() {
        rules.push(json!({
            "domain": [spec.host],
            "server": "dns-direct"
        }));
    }

    json!({
        "servers": [
            {
                "tag": "dns-remote",
                "type": "udp",
                "server": "1.1.1.1",
                "detour": "proxy"
            },
            {
                "tag": "dns-direct",
                "type": "local"
            }
        ],
        "rules": rules,
        "final": "dns-remote"
    })
}

fn build_route() -> Value {
    json!({
        "default_domain_resolver": "dns-direct",
        "rules": [
            {
                "inbound": ["probe"],
                "outbound": "proxy"
            },
            {
                "ip_cidr": [
                    "127.0.0.0/8",
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "169.254.0.0/16",
                    "::1/128",
                    "fc00::/7"
                ],
                "outbound": "direct"
            }
        ],
        "final": "proxy"
    })
}

pub fn write_config(dir: &Path, config: &EngineConfig) -> Result<PathBuf, AppError> {
    let path = dir.join(CONFIG_FILE_NAME);
    write_config_to_path(&path, config)?;
    Ok(path)
}

pub fn write_config_to_path(path: &Path, config: &EngineConfig) -> Result<(), AppError> {
    if let Some(dir) = path.parent() {
        ensure_dir_0700(dir)?;
    }
    let content = config.to_json_string()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(content.as_bytes())?;
        file.flush()?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        file.write_all(content.as_bytes())?;
        file.flush()?;
    }

    Ok(())
}

pub fn remove_config(path: &Path) -> Result<(), AppError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}
