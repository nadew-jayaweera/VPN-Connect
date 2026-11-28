use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;

use crate::error::{AppError, ErrorCode};
use crate::profile::{ProfileSpec, Protocol, Security, Transport, SS_ALLOWED_METHODS};

use super::{
    field_invalid, format_host_port, normalize_name, parse_host_port, parse_query, pct_decode,
    pct_encode, split_fragment,
};

pub(crate) fn parse(rest: &str) -> Result<ProfileSpec, AppError> {
    let (before_frag, frag) = split_fragment(rest);

    let (method, password, host, port) =
        if let Some((userinfo, host_and_query)) = before_frag.split_once('@') {
            // SIP002
            let (host_port_raw, query_raw) = match host_and_query.split_once('?') {
                Some((hp, q)) => (hp.trim_end_matches('/'), Some(q)),
                None => (host_and_query.trim_end_matches('/'), None),
            };
            if let Some(q) = query_raw {
                let params = parse_query(q);
                if params.contains_key("plugin") {
                    return Err(field_invalid("plugin", "plugins are not supported"));
                }
            }
            let (host, port) = parse_host_port(host_port_raw)?;
            let (method, password) = parse_userinfo(userinfo)?;
            (method, password, host, port)
        } else {
            // Legacy: ss://base64(method:password@host:port)#name
            let b64_part = before_frag.split('?').next().unwrap_or(before_frag);
            let decoded =
                decode_b64_str(b64_part).ok_or_else(|| AppError::new(ErrorCode::LinkMalformed))?;
            let (cred, host_port) = decoded
                .rsplit_once('@')
                .ok_or_else(|| AppError::new(ErrorCode::LinkMalformed))?;
            let (method, password) = cred
                .split_once(':')
                .ok_or_else(|| AppError::new(ErrorCode::LinkMalformed))?;
            let (host, port) = parse_host_port(host_port)?;
            (method.to_string(), password.to_string(), host, port)
        };

    if !SS_ALLOWED_METHODS.contains(&method.as_str()) {
        return Err(field_invalid("method", "unsupported shadowsocks method"));
    }
    if password.is_empty() {
        return Err(field_invalid("password", "must not be empty"));
    }

    let raw_name = frag.map(pct_decode).unwrap_or_default();
    let name = normalize_name(&raw_name, &host, port);

    Ok(ProfileSpec {
        name,
        protocol: Protocol::Shadowsocks,
        host,
        port,
        user_id: None,
        password: Some(password),
        ss_method: Some(method),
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
    })
}

pub(crate) fn serialize(spec: &ProfileSpec) -> String {
    let method = spec.ss_method.as_deref().unwrap_or("");
    let password = spec.password.as_deref().unwrap_or("");
    let userinfo = URL_SAFE_NO_PAD.encode(format!("{method}:{password}").as_bytes());
    let hp = format_host_port(&spec.host, spec.port);
    let frag = pct_encode(&spec.name);
    format!("ss://{userinfo}@{hp}#{frag}")
}

fn parse_userinfo(raw: &str) -> Result<(String, String), AppError> {
    if let Some(decoded) = decode_b64_str(raw) {
        if let Some((m, p)) = decoded.split_once(':') {
            return Ok((m.to_string(), p.to_string()));
        }
    }
    let pct = pct_decode(raw);
    let (m, p) = pct
        .split_once(':')
        .ok_or_else(|| AppError::new(ErrorCode::LinkMalformed))?;
    Ok((m.to_string(), p.to_string()))
}

fn decode_b64_str(s: &str) -> Option<String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .or_else(|_| STANDARD.decode(s))
        .ok()?;
    String::from_utf8(bytes).ok()
}
