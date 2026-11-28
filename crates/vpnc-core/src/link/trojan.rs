use crate::error::{AppError, ErrorCode};
use crate::profile::{ProfileSpec, Protocol, Security};

use super::vless::{parse_common_params, serialize_common_query};
use super::{
    field_invalid, format_host_port, parse_host_port, parse_query, parse_security, parse_transport,
    pct_decode, pct_encode, split_fragment,
};

pub(crate) fn parse(rest: &str) -> Result<ProfileSpec, AppError> {
    let (before_frag, frag) = split_fragment(rest);
    let (pw_raw, host_and_query) = before_frag
        .split_once('@')
        .ok_or_else(|| AppError::new(ErrorCode::LinkMalformed))?;

    let password = pct_decode(pw_raw);
    if password.is_empty() {
        return Err(field_invalid("password", "must not be empty"));
    }

    let (host_port_raw, query_raw) = match host_and_query.split_once('?') {
        Some((hp, q)) => (hp, Some(q)),
        None => (host_and_query, None),
    };
    let (host, port) = parse_host_port(host_port_raw)?;
    let params = query_raw.map(parse_query).unwrap_or_default();

    let transport = parse_transport(params.get("type").map(String::as_str), "type")?;
    let security = parse_security(params.get("security").map(String::as_str), Security::Tls)?;

    let mut spec = parse_common_params(
        params,
        Protocol::Trojan,
        None,
        Some(password),
        host,
        port,
        transport,
        security,
        frag,
    )?;
    // Flow is VLESS-only.
    spec.flow = None;
    if spec.security == Security::Reality && spec.fingerprint.is_none() {
        spec.fingerprint = Some("chrome".to_string());
    }

    Ok(spec)
}

pub(crate) fn serialize(spec: &ProfileSpec) -> String {
    let pw = pct_encode(spec.password.as_deref().unwrap_or(""));
    let hp = format_host_port(&spec.host, spec.port);
    let query = serialize_common_query(spec, false);
    let frag = pct_encode(&spec.name);
    format!("trojan://{pw}@{hp}?{query}#{frag}")
}
