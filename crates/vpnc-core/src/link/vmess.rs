use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::error::{AppError, ErrorCode};
use crate::profile::{ProfileSpec, Protocol, Security, Transport, VMESS_ALLOWED_SECURITIES};

use super::{field_invalid, normalize_name, parse_port, parse_transport};

#[derive(Debug, Deserialize)]
struct VmessJson {
    #[allow(dead_code)]
    v: Option<Value>,
    ps: Option<String>,
    add: Option<String>,
    port: Option<Value>,
    id: Option<String>,
    aid: Option<Value>,
    scy: Option<String>,
    net: Option<String>,
    host: Option<String>,
    path: Option<String>,
    tls: Option<String>,
    sni: Option<String>,
    alpn: Option<String>,
    fp: Option<String>,
}

#[derive(Debug, Serialize)]
struct VmessOut<'a> {
    v: &'static str,
    ps: &'a str,
    add: &'a str,
    port: u16,
    id: &'a str,
    aid: u8,
    scy: &'a str,
    net: &'a str,
    host: &'a str,
    path: &'a str,
    tls: &'a str,
    sni: &'a str,
    alpn: &'a str,
    fp: &'a str,
}

pub(crate) fn parse(rest: &str) -> Result<ProfileSpec, AppError> {
    let payload = rest.trim();
    if payload.is_empty() {
        return Err(AppError::new(ErrorCode::LinkMalformed));
    }

    let bytes = decode_b64_any(payload).ok_or_else(|| AppError::new(ErrorCode::LinkMalformed))?;
    let json: VmessJson =
        serde_json::from_slice(&bytes).map_err(|_| AppError::new(ErrorCode::LinkMalformed))?;

    let host = json
        .add
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_whitespace))
        .ok_or_else(|| field_invalid("add", "invalid host"))?
        .to_string();

    let port = parse_json_port(json.port.as_ref())?;

    let user_id = json
        .id
        .as_deref()
        .ok_or_else(|| field_invalid("id", "required"))?;
    if Uuid::parse_str(user_id).is_err() {
        return Err(field_invalid("id", "must be a valid UUID"));
    }

    if let Some(ref aid) = json.aid {
        let ok = match aid {
            Value::Number(n) => n.as_u64() == Some(0),
            Value::String(s) => s.trim().is_empty() || s.trim() == "0",
            Value::Null => true,
            _ => false,
        };
        if !ok {
            return Err(field_invalid("aid", "must be 0"));
        }
    }

    let scy = json
        .scy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");
    if !VMESS_ALLOWED_SECURITIES.contains(&scy) {
        return Err(field_invalid("scy", "unsupported vmess security"));
    }

    let transport = parse_transport(json.net.as_deref().map(str::trim), "net")?;

    let security = match json.tls.as_deref().map(str::trim) {
        None | Some("") | Some("none") => Security::None,
        Some("tls") => Security::Tls,
        Some(_) => return Err(field_invalid("tls", "must be empty or tls")),
    };

    let raw_host = json.host.filter(|v| !v.is_empty());
    let raw_path = json.path.filter(|v| !v.is_empty());

    let (transport_host, transport_path, grpc_service_name) = match transport {
        Transport::Tcp => (None, None, None),
        Transport::Ws | Transport::HttpUpgrade => {
            if let Some(ref p) = raw_path {
                if !p.starts_with('/') {
                    return Err(field_invalid("path", "must start with /"));
                }
            }
            (raw_host, raw_path, None)
        }
        Transport::Grpc => (None, None, raw_path),
    };

    let (sni, alpn, fingerprint) = match security {
        Security::None => (None, None, None),
        Security::Tls => (
            json.sni.filter(|v| !v.is_empty()),
            json.alpn.filter(|v| !v.is_empty()),
            json.fp.filter(|v| !v.is_empty()),
        ),
        Security::Reality => unreachable!(),
    };

    let name = normalize_name(json.ps.as_deref().unwrap_or(""), &host, port);

    Ok(ProfileSpec {
        name,
        protocol: Protocol::Vmess,
        host,
        port,
        user_id: Some(user_id.to_string()),
        password: None,
        ss_method: None,
        vmess_security: Some(scy.to_string()),
        flow: None,
        transport,
        transport_host,
        transport_path,
        grpc_service_name,
        security,
        sni,
        alpn,
        fingerprint,
        allow_insecure: false,
        reality_public_key: None,
        reality_short_id: None,
    })
}

pub(crate) fn serialize(spec: &ProfileSpec) -> String {
    let path_val = match spec.transport {
        Transport::Grpc => spec.grpc_service_name.as_deref().unwrap_or(""),
        _ => spec.transport_path.as_deref().unwrap_or(""),
    };
    let out = VmessOut {
        v: "2",
        ps: &spec.name,
        add: &spec.host,
        port: spec.port,
        id: spec.user_id.as_deref().unwrap_or(""),
        aid: 0,
        scy: spec.vmess_security.as_deref().unwrap_or("auto"),
        net: spec.transport.as_str(),
        host: spec.transport_host.as_deref().unwrap_or(""),
        path: path_val,
        tls: if spec.security == Security::Tls {
            "tls"
        } else {
            ""
        },
        sni: spec.sni.as_deref().unwrap_or(""),
        alpn: spec.alpn.as_deref().unwrap_or(""),
        fp: spec.fingerprint.as_deref().unwrap_or(""),
    };
    let json = serde_json::to_string(&out).expect("serializable vmess json");
    let encoded = STANDARD.encode(json.as_bytes());
    format!("vmess://{encoded}")
}

fn decode_b64_any(s: &str) -> Option<Vec<u8>> {
    STANDARD
        .decode(s)
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| URL_SAFE_NO_PAD.decode(s))
        .ok()
}

fn parse_json_port(val: Option<&Value>) -> Result<u16, AppError> {
    match val {
        Some(Value::Number(n)) => {
            let p = n
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .filter(|&p| p >= 1)
                .ok_or_else(|| field_invalid("port", "must be 1..65535"))?;
            Ok(p)
        }
        Some(Value::String(s)) => parse_port(s.trim()),
        _ => Err(field_invalid("port", "must be 1..65535")),
    }
}
