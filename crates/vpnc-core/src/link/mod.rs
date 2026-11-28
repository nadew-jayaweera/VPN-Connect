pub mod shadowsocks;
pub mod trojan;
pub mod vless;
pub mod vmess;

use std::collections::BTreeMap;

use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};

use crate::error::{AppError, ErrorCode};
use crate::profile::{self, ProfileSpec, Protocol, Security, Transport};

pub fn parse(input: &str) -> Result<ProfileSpec, AppError> {
    let trimmed = input.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| AppError::new(ErrorCode::LinkMalformed))?;
    if scheme.is_empty() {
        return Err(AppError::new(ErrorCode::LinkMalformed));
    }

    let spec = match scheme.to_ascii_lowercase().as_str() {
        "vless" => vless::parse(rest)?,
        "vmess" => vmess::parse(rest)?,
        "trojan" => trojan::parse(rest)?,
        "ss" => shadowsocks::parse(rest)?,
        _ => return Err(AppError::new(ErrorCode::LinkUnsupportedScheme)),
    };

    profile::validate(&spec)?;
    Ok(spec)
}

pub fn serialize(spec: &ProfileSpec) -> String {
    match spec.protocol {
        Protocol::Vless => vless::serialize(spec),
        Protocol::Vmess => vmess::serialize(spec),
        Protocol::Trojan => trojan::serialize(spec),
        Protocol::Shadowsocks => shadowsocks::serialize(spec),
    }
}

pub(crate) fn field_invalid(field: &str, reason: &str) -> AppError {
    AppError::new(ErrorCode::LinkFieldInvalid)
        .with_param("field", field)
        .with_param("reason", reason)
}

pub(crate) fn pct_decode(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

pub(crate) fn pct_encode(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

pub(crate) fn normalize_name(raw_name: &str, host: &str, port: u16) -> String {
    let trimmed = raw_name.trim();
    if trimmed.is_empty() {
        let fallback = format!("{host}:{port}");
        return fallback.chars().take(100).collect();
    }
    trimmed.chars().take(100).collect()
}

pub(crate) fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) fn parse_host_port(input: &str) -> Result<(String, u16), AppError> {
    if let Some(rest) = input.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| AppError::new(ErrorCode::LinkMalformed))?;
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| AppError::new(ErrorCode::LinkMalformed))?;
        if host.is_empty() || host.chars().any(char::is_whitespace) {
            return Err(field_invalid("host", "invalid host"));
        }
        let port = parse_port(port_str)?;
        return Ok((host.to_string(), port));
    }

    let (host, port_str) = input
        .rsplit_once(':')
        .ok_or_else(|| AppError::new(ErrorCode::LinkMalformed))?;
    if host.is_empty() || host.contains(':') || host.chars().any(char::is_whitespace) {
        return Err(field_invalid("host", "invalid host"));
    }
    let port = parse_port(port_str)?;
    Ok((host.to_string(), port))
}

pub(crate) fn parse_port(s: &str) -> Result<u16, AppError> {
    let port = s
        .parse::<u16>()
        .map_err(|_| field_invalid("port", "must be 1..65535"))?;
    if port == 0 {
        return Err(field_invalid("port", "must be 1..65535"));
    }
    Ok(port)
}

pub(crate) fn split_fragment(input: &str) -> (&str, Option<&str>) {
    match input.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (input, None),
    }
}

pub(crate) fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        map.insert(pct_decode(k), pct_decode(v));
    }
    map
}

pub(crate) fn parse_transport(raw: Option<&str>, field: &str) -> Result<Transport, AppError> {
    match raw {
        None | Some("") | Some("tcp") => Ok(Transport::Tcp),
        Some("ws") => Ok(Transport::Ws),
        Some("grpc") => Ok(Transport::Grpc),
        Some("httpupgrade") => Ok(Transport::HttpUpgrade),
        Some(_) => Err(field_invalid(field, "unsupported transport")),
    }
}

pub(crate) fn parse_security(raw: Option<&str>, default: Security) -> Result<Security, AppError> {
    match raw {
        None | Some("") => Ok(default),
        Some("none") => Ok(Security::None),
        Some("tls") => Ok(Security::Tls),
        Some("reality") => Ok(Security::Reality),
        Some(_) => Err(field_invalid("security", "unsupported security")),
    }
}

pub(crate) fn is_base64url_43(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) fn is_valid_reality_sid(s: &str) -> bool {
    s.len() <= 16 && s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
