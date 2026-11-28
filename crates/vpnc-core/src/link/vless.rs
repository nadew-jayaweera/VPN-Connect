use std::collections::BTreeMap;

use uuid::Uuid;

use crate::error::{AppError, ErrorCode};
use crate::profile::{ProfileSpec, Protocol, Security, Transport};

use super::{
    field_invalid, format_host_port, is_base64url_43, is_valid_reality_sid, normalize_name,
    parse_host_port, parse_query, parse_security, parse_transport, pct_decode, pct_encode,
    split_fragment,
};

pub(crate) fn parse(rest: &str) -> Result<ProfileSpec, AppError> {
    let (before_frag, frag) = split_fragment(rest);
    let (user_raw, host_and_query) = before_frag
        .split_once('@')
        .ok_or_else(|| AppError::new(ErrorCode::LinkMalformed))?;

    if Uuid::parse_str(user_raw).is_err() {
        return Err(field_invalid("id", "must be a valid UUID"));
    }

    let (host_port_raw, query_raw) = match host_and_query.split_once('?') {
        Some((hp, q)) => (hp, Some(q)),
        None => (host_and_query, None),
    };
    let (host, port) = parse_host_port(host_port_raw)?;
    let params = query_raw.map(parse_query).unwrap_or_default();

    if let Some(enc) = params.get("encryption").map(String::as_str) {
        if !enc.is_empty() && enc != "none" {
            return Err(field_invalid("encryption", "must be none"));
        }
    }

    let transport = parse_transport(params.get("type").map(String::as_str), "type")?;
    let security = parse_security(params.get("security").map(String::as_str), Security::None)?;

    let mut spec = parse_common_params(
        params,
        Protocol::Vless,
        Some(user_raw.to_string()),
        None,
        host.clone(),
        port,
        transport,
        security,
        frag,
    )?;

    if let Some(ref flow) = spec.flow {
        if flow != "xtls-rprx-vision" {
            return Err(field_invalid("flow", "unsupported flow"));
        }
        if spec.transport != Transport::Tcp
            || !matches!(spec.security, Security::Tls | Security::Reality)
        {
            return Err(field_invalid("flow", "only valid with tcp and tls/reality"));
        }
    }

    if spec.security == Security::Reality && spec.fingerprint.is_none() {
        spec.fingerprint = Some("chrome".to_string());
    }

    Ok(spec)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_common_params(
    params: BTreeMap<String, String>,
    protocol: Protocol,
    user_id: Option<String>,
    password: Option<String>,
    host: String,
    port: u16,
    transport: Transport,
    security: Security,
    frag: Option<&str>,
) -> Result<ProfileSpec, AppError> {
    let raw_name = frag.map(pct_decode).unwrap_or_default();
    let name = normalize_name(&raw_name, &host, port);

    let flow = params.get("flow").filter(|v| !v.is_empty()).cloned();

    let (transport_host, transport_path, grpc_service_name) = match transport {
        Transport::Tcp => (None, None, None),
        Transport::Ws | Transport::HttpUpgrade => {
            let th = params.get("host").filter(|v| !v.is_empty()).cloned();
            let tp = params.get("path").filter(|v| !v.is_empty()).cloned();
            if let Some(ref p) = tp {
                if !p.starts_with('/') {
                    return Err(field_invalid("path", "must start with /"));
                }
            }
            (th, tp, None)
        }
        Transport::Grpc => {
            let svc = params.get("serviceName").filter(|v| !v.is_empty()).cloned();
            (None, None, svc)
        }
    };

    let allow_insecure = match params.get("allowInsecure").map(String::as_str) {
        None | Some("") | Some("0") => false,
        Some("1") => true,
        Some(_) => return Err(field_invalid("allowInsecure", "must be 0 or 1")),
    };

    let (sni, alpn, fingerprint, allow_insecure, reality_public_key, reality_short_id) =
        match security {
            Security::None => {
                if allow_insecure {
                    return Err(field_invalid("allowInsecure", "only valid with tls"));
                }
                (None, None, None, false, None, None)
            }
            Security::Tls => {
                let sni = params.get("sni").filter(|v| !v.is_empty()).cloned();
                let alpn = params.get("alpn").filter(|v| !v.is_empty()).cloned();
                let fp = params.get("fp").filter(|v| !v.is_empty()).cloned();
                (sni, alpn, fp, allow_insecure, None, None)
            }
            Security::Reality => {
                if allow_insecure {
                    return Err(field_invalid("allowInsecure", "only valid with tls"));
                }
                let sni = params
                    .get("sni")
                    .filter(|v| !v.is_empty())
                    .cloned()
                    .ok_or_else(|| field_invalid("sni", "required for reality"))?;
                let pbk = params
                    .get("pbk")
                    .filter(|v| !v.is_empty())
                    .cloned()
                    .ok_or_else(|| field_invalid("pbk", "required for reality"))?;
                if !is_base64url_43(&pbk) {
                    return Err(field_invalid("pbk", "must be 43 base64url chars"));
                }
                let sid = params.get("sid").cloned().unwrap_or_default();
                if !is_valid_reality_sid(&sid) {
                    return Err(field_invalid("sid", "must be even-length hex 0..16 chars"));
                }
                let alpn = params.get("alpn").filter(|v| !v.is_empty()).cloned();
                let fp = params.get("fp").filter(|v| !v.is_empty()).cloned();
                (Some(sni), alpn, fp, false, Some(pbk), Some(sid))
            }
        };

    Ok(ProfileSpec {
        name,
        protocol,
        host,
        port,
        user_id,
        password,
        ss_method: None,
        vmess_security: None,
        flow,
        transport,
        transport_host,
        transport_path,
        grpc_service_name,
        security,
        sni,
        alpn,
        fingerprint,
        allow_insecure,
        reality_public_key,
        reality_short_id,
    })
}

pub(crate) fn serialize(spec: &ProfileSpec) -> String {
    let uid = spec.user_id.as_deref().unwrap_or("");
    let hp = format_host_port(&spec.host, spec.port);
    let query = serialize_common_query(spec, true);
    let frag = pct_encode(&spec.name);
    format!("vless://{uid}@{hp}?{query}#{frag}")
}

pub(crate) fn serialize_common_query(spec: &ProfileSpec, include_encryption: bool) -> String {
    let mut parts = Vec::new();
    if include_encryption {
        parts.push("encryption=none".to_string());
    }
    parts.push(format!("type={}", spec.transport.as_str()));
    parts.push(format!("security={}", spec.security.as_str()));

    if let Some(ref th) = spec.transport_host {
        parts.push(format!("host={}", pct_encode(th)));
    }
    if let Some(ref tp) = spec.transport_path {
        parts.push(format!("path={}", pct_encode(tp)));
    }
    if let Some(ref svc) = spec.grpc_service_name {
        parts.push(format!("serviceName={}", pct_encode(svc)));
    }
    if let Some(ref sni) = spec.sni {
        parts.push(format!("sni={}", pct_encode(sni)));
    }
    if let Some(ref alpn) = spec.alpn {
        parts.push(format!("alpn={}", pct_encode(alpn)));
    }
    if let Some(ref fp) = spec.fingerprint {
        parts.push(format!("fp={}", pct_encode(fp)));
    }
    if spec.allow_insecure {
        parts.push("allowInsecure=1".to_string());
    }
    if let Some(ref flow) = spec.flow {
        parts.push(format!("flow={}", pct_encode(flow)));
    }
    if let Some(ref pbk) = spec.reality_public_key {
        parts.push(format!("pbk={}", pct_encode(pbk)));
    }
    if let Some(ref sid) = spec.reality_short_id {
        parts.push(format!("sid={}", pct_encode(sid)));
    }
    parts.join("&")
}
