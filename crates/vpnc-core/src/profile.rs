use std::fmt::Write as _;

use rusqlite::{params, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::audit::{append_in_tx, AuditEvent, AuditOutcome, NewAuditEntry};
use crate::clock::{Clock, IdGen};
use crate::error::{AppError, ErrorCode};
use crate::store::Store;

pub const SS_ALLOWED_METHODS: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
];

pub const VMESS_ALLOWED_SECURITIES: &[&str] = &["auto", "aes-128-gcm", "chacha20-poly1305", "none"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
}

impl Protocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Protocol::Vless => "vless",
            Protocol::Vmess => "vmess",
            Protocol::Trojan => "trojan",
            Protocol::Shadowsocks => "shadowsocks",
        }
    }

    pub fn from_db_str(s: &str) -> Result<Self, AppError> {
        match s {
            "vless" => Ok(Protocol::Vless),
            "vmess" => Ok(Protocol::Vmess),
            "trojan" => Ok(Protocol::Trojan),
            "shadowsocks" => Ok(Protocol::Shadowsocks),
            _ => Err(AppError::new(ErrorCode::StorageError)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Ws,
    Grpc,
    #[serde(rename = "httpupgrade")]
    HttpUpgrade,
}

impl Transport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Ws => "ws",
            Transport::Grpc => "grpc",
            Transport::HttpUpgrade => "httpupgrade",
        }
    }

    pub fn from_db_str(s: &str) -> Result<Self, AppError> {
        match s {
            "tcp" => Ok(Transport::Tcp),
            "ws" => Ok(Transport::Ws),
            "grpc" => Ok(Transport::Grpc),
            "httpupgrade" => Ok(Transport::HttpUpgrade),
            _ => Err(AppError::new(ErrorCode::StorageError)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    None,
    Tls,
    Reality,
}

impl Security {
    pub const fn as_str(self) -> &'static str {
        match self {
            Security::None => "none",
            Security::Tls => "tls",
            Security::Reality => "reality",
        }
    }

    pub fn from_db_str(s: &str) -> Result<Self, AppError> {
        match s {
            "none" => Ok(Security::None),
            "tls" => Ok(Security::Tls),
            "reality" => Ok(Security::Reality),
            _ => Err(AppError::new(ErrorCode::StorageError)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImportSource {
    Clipboard,
    Qr,
    File,
    Text,
    Manual,
}

impl ImportSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            ImportSource::Clipboard => "clipboard",
            ImportSource::Qr => "qr",
            ImportSource::File => "file",
            ImportSource::Text => "text",
            ImportSource::Manual => "manual",
        }
    }

    pub fn from_db_str(s: &str) -> Result<Self, AppError> {
        match s {
            "clipboard" => Ok(ImportSource::Clipboard),
            "qr" => Ok(ImportSource::Qr),
            "file" => Ok(ImportSource::File),
            "text" => Ok(ImportSource::Text),
            "manual" => Ok(ImportSource::Manual),
            _ => Err(AppError::new(ErrorCode::StorageError)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSpec {
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub user_id: Option<String>,
    pub password: Option<String>,
    pub ss_method: Option<String>,
    pub vmess_security: Option<String>,
    pub flow: Option<String>,
    pub transport: Transport,
    pub transport_host: Option<String>,
    pub transport_path: Option<String>,
    pub grpc_service_name: Option<String>,
    pub security: Security,
    pub sni: Option<String>,
    pub alpn: Option<String>,
    pub fingerprint: Option<String>,
    pub allow_insecure: bool,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub id: String,
    pub spec: ProfileSpec,
    pub dedupe_key: String,
    pub sort_order: i64,
    pub import_source: ImportSource,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_connected_at: Option<i64>,
    pub deleted_at: Option<i64>,
}

fn validation_err(field: &str, reason: &str) -> AppError {
    AppError::new(ErrorCode::ValidationFailed)
        .with_param("field", field)
        .with_param("reason", reason)
}

fn require_none<T>(opt: &Option<T>, field: &str, reason: &str) -> Result<(), AppError> {
    if opt.is_some() {
        return Err(validation_err(field, reason));
    }
    Ok(())
}

pub fn validate(spec: &ProfileSpec) -> Result<(), AppError> {
    let name_len = spec.name.chars().count();
    if !(1..=100).contains(&name_len) {
        return Err(validation_err("name", "must be 1..100 characters"));
    }

    if spec.host.is_empty() || spec.host.len() > 253 || spec.host.chars().any(char::is_whitespace) {
        return Err(validation_err(
            "host",
            "must be 1..253 characters with no whitespace",
        ));
    }

    if spec.port == 0 {
        return Err(validation_err("port", "must be 1..65535"));
    }

    match spec.protocol {
        Protocol::Vless => {
            let uid = spec
                .user_id
                .as_deref()
                .ok_or_else(|| validation_err("user_id", "required for vless"))?;
            if Uuid::parse_str(uid).is_err() {
                return Err(validation_err("user_id", "must be a valid UUID"));
            }
            require_none(&spec.password, "password", "not applicable to vless")?;
            require_none(&spec.ss_method, "ss_method", "not applicable to vless")?;
            require_none(
                &spec.vmess_security,
                "vmess_security",
                "not applicable to vless",
            )?;
        }
        Protocol::Vmess => {
            let uid = spec
                .user_id
                .as_deref()
                .ok_or_else(|| validation_err("user_id", "required for vmess"))?;
            if Uuid::parse_str(uid).is_err() {
                return Err(validation_err("user_id", "must be a valid UUID"));
            }
            if let Some(ref scy) = spec.vmess_security {
                if !VMESS_ALLOWED_SECURITIES.contains(&scy.as_str()) {
                    return Err(validation_err(
                        "vmess_security",
                        "must be auto, aes-128-gcm, chacha20-poly1305, or none",
                    ));
                }
            }
            require_none(&spec.password, "password", "not applicable to vmess")?;
            require_none(&spec.ss_method, "ss_method", "not applicable to vmess")?;
            require_none(&spec.flow, "flow", "not applicable to vmess")?;
        }
        Protocol::Trojan => {
            let pw = spec
                .password
                .as_deref()
                .ok_or_else(|| validation_err("password", "required for trojan"))?;
            if pw.is_empty() {
                return Err(validation_err("password", "must not be empty"));
            }
            require_none(&spec.user_id, "user_id", "not applicable to trojan")?;
            require_none(&spec.ss_method, "ss_method", "not applicable to trojan")?;
            require_none(
                &spec.vmess_security,
                "vmess_security",
                "not applicable to trojan",
            )?;
            require_none(&spec.flow, "flow", "not applicable to trojan")?;
        }
        Protocol::Shadowsocks => {
            let pw = spec
                .password
                .as_deref()
                .ok_or_else(|| validation_err("password", "required for shadowsocks"))?;
            if pw.is_empty() {
                return Err(validation_err("password", "must not be empty"));
            }
            let method = spec
                .ss_method
                .as_deref()
                .ok_or_else(|| validation_err("ss_method", "required for shadowsocks"))?;
            if !SS_ALLOWED_METHODS.contains(&method) {
                return Err(validation_err(
                    "ss_method",
                    "unsupported shadowsocks method",
                ));
            }
            require_none(&spec.user_id, "user_id", "not applicable to shadowsocks")?;
            require_none(
                &spec.vmess_security,
                "vmess_security",
                "not applicable to shadowsocks",
            )?;
            require_none(&spec.flow, "flow", "not applicable to shadowsocks")?;
        }
    }

    if let Some(ref flow) = spec.flow {
        if flow != "xtls-rprx-vision" {
            return Err(validation_err("flow", "must be xtls-rprx-vision"));
        }
        if spec.transport != Transport::Tcp {
            return Err(validation_err("flow", "only valid with tcp transport"));
        }
        if !matches!(spec.security, Security::Tls | Security::Reality) {
            return Err(validation_err("flow", "only valid with tls or reality"));
        }
    }

    match spec.transport {
        Transport::Tcp => {
            require_none(
                &spec.transport_host,
                "transport_host",
                "not applicable to tcp",
            )?;
            require_none(
                &spec.transport_path,
                "transport_path",
                "not applicable to tcp",
            )?;
            require_none(
                &spec.grpc_service_name,
                "grpc_service_name",
                "not applicable to tcp",
            )?;
        }
        Transport::Ws | Transport::HttpUpgrade => {
            if let Some(ref path) = spec.transport_path {
                if !path.starts_with('/') {
                    return Err(validation_err("transport_path", "must start with /"));
                }
            }
            require_none(
                &spec.grpc_service_name,
                "grpc_service_name",
                "not applicable to ws/httpupgrade",
            )?;
        }
        Transport::Grpc => {
            require_none(
                &spec.transport_host,
                "transport_host",
                "not applicable to grpc",
            )?;
            require_none(
                &spec.transport_path,
                "transport_path",
                "not applicable to grpc",
            )?;
            if let Some(ref svc) = spec.grpc_service_name {
                if svc.is_empty() {
                    return Err(validation_err("grpc_service_name", "must not be empty"));
                }
            }
        }
    }

    match spec.security {
        Security::None => {
            if spec.allow_insecure {
                return Err(validation_err("allow_insecure", "only valid with tls"));
            }
            require_none(&spec.sni, "sni", "not applicable when security is none")?;
            require_none(&spec.alpn, "alpn", "not applicable when security is none")?;
            require_none(
                &spec.fingerprint,
                "fingerprint",
                "not applicable when security is none",
            )?;
            require_none(
                &spec.reality_public_key,
                "reality_public_key",
                "not applicable when security is none",
            )?;
            require_none(
                &spec.reality_short_id,
                "reality_short_id",
                "not applicable when security is none",
            )?;
        }
        Security::Tls => {
            require_none(
                &spec.reality_public_key,
                "reality_public_key",
                "not applicable to tls",
            )?;
            require_none(
                &spec.reality_short_id,
                "reality_short_id",
                "not applicable to tls",
            )?;
        }
        Security::Reality => {
            if spec.allow_insecure {
                return Err(validation_err("allow_insecure", "only valid with tls"));
            }
            let sni = spec
                .sni
                .as_deref()
                .ok_or_else(|| validation_err("sni", "required for reality"))?;
            if sni.is_empty() {
                return Err(validation_err("sni", "must not be empty for reality"));
            }

            let pbk = spec
                .reality_public_key
                .as_deref()
                .ok_or_else(|| validation_err("reality_public_key", "required for reality"))?;
            if !is_base64url_43(pbk) {
                return Err(validation_err(
                    "reality_public_key",
                    "must be 43 base64url characters",
                ));
            }

            let sid = spec
                .reality_short_id
                .as_deref()
                .ok_or_else(|| validation_err("reality_short_id", "required for reality"))?;
            if sid.len() > 16 || sid.len() % 2 != 0 || !sid.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(validation_err(
                    "reality_short_id",
                    "must be even-length hex of 0..16 chars",
                ));
            }
        }
    }

    Ok(())
}

fn is_base64url_43(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn dedupe_key(spec: &ProfileSpec) -> String {
    let credential = match spec.protocol {
        Protocol::Vless | Protocol::Vmess => spec.user_id.as_deref().unwrap_or(""),
        Protocol::Trojan | Protocol::Shadowsocks => spec.password.as_deref().unwrap_or(""),
    };

    let mut hasher = Sha256::new();
    for part in [
        spec.protocol.as_str(),
        &spec.host.to_ascii_lowercase(),
        &spec.port.to_string(),
        credential,
        spec.transport.as_str(),
        spec.transport_path.as_deref().unwrap_or(""),
        spec.security.as_str(),
        spec.sni.as_deref().unwrap_or(""),
    ] {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

pub struct ProfileRepo<'a> {
    store: &'a Store,
    clock: &'a dyn Clock,
    id_gen: &'a dyn IdGen,
}

impl<'a> ProfileRepo<'a> {
    pub fn new(store: &'a Store, clock: &'a dyn Clock, id_gen: &'a dyn IdGen) -> Self {
        Self {
            store,
            clock,
            id_gen,
        }
    }

    pub fn create(&self, spec: &ProfileSpec, source: ImportSource) -> Result<Profile, AppError> {
        validate(spec)?;
        let key = dedupe_key(spec);
        let id = self.id_gen.next_id();
        let now = self.clock.now_ms();

        self.store.write_tx(|tx| {
            let existing: Option<String> = tx
                .query_row(
                    "SELECT id FROM profile WHERE dedupe_key = ?1 AND deleted_at IS NULL",
                    params![&key],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(dup_id) = existing {
                return Err(
                    AppError::new(ErrorCode::ProfileDuplicate).with_param("duplicate_of", dup_id)
                );
            }

            let sort_order: i64 = tx.query_row(
                "SELECT COALESCE(MAX(sort_order), 0) + 1 FROM profile",
                [],
                |row| row.get(0),
            )?;

            tx.execute(
                "INSERT INTO profile (
                    id, name, protocol, host, port, user_id, password, ss_method,
                    vmess_security, flow, transport, transport_host, transport_path,
                    grpc_service_name, security, sni, alpn, fingerprint, allow_insecure,
                    reality_public_key, reality_short_id, dedupe_key, sort_order,
                    import_source, created_at, updated_at, last_connected_at, deleted_at
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                    ?9, ?10, ?11, ?12, ?13,
                    ?14, ?15, ?16, ?17, ?18, ?19,
                    ?20, ?21, ?22, ?23,
                    ?24, ?25, ?26, NULL, NULL
                )",
                params![
                    &id,
                    &spec.name,
                    spec.protocol.as_str(),
                    &spec.host,
                    i64::from(spec.port),
                    &spec.user_id,
                    &spec.password,
                    &spec.ss_method,
                    &spec.vmess_security,
                    &spec.flow,
                    spec.transport.as_str(),
                    &spec.transport_host,
                    &spec.transport_path,
                    &spec.grpc_service_name,
                    spec.security.as_str(),
                    &spec.sni,
                    &spec.alpn,
                    &spec.fingerprint,
                    i64::from(spec.allow_insecure),
                    &spec.reality_public_key,
                    &spec.reality_short_id,
                    &key,
                    sort_order,
                    source.as_str(),
                    now,
                    now,
                ],
            )?;

            append_in_tx(
                tx,
                now,
                &NewAuditEntry {
                    event: AuditEvent::ProfileCreated,
                    profile_id: Some(id.clone()),
                    session_id: None,
                    outcome: AuditOutcome::Ok,
                    error_code: None,
                    detail: None,
                },
            )?;

            Ok(Profile {
                id,
                spec: spec.clone(),
                dedupe_key: key,
                sort_order,
                import_source: source,
                created_at: now,
                updated_at: now,
                last_connected_at: None,
                deleted_at: None,
            })
        })
    }

    pub fn get(&self, id: &str) -> Result<Profile, AppError> {
        self.store.read(|conn| {
            let row = conn
                .query_row(
                    "SELECT id, name, protocol, host, port, user_id, password, ss_method,
                            vmess_security, flow, transport, transport_host, transport_path,
                            grpc_service_name, security, sni, alpn, fingerprint, allow_insecure,
                            reality_public_key, reality_short_id, dedupe_key, sort_order,
                            import_source, created_at, updated_at, last_connected_at, deleted_at
                     FROM profile
                     WHERE id = ?1 AND deleted_at IS NULL",
                    params![id],
                    map_profile_row,
                )
                .optional()?;
            row.ok_or_else(|| AppError::new(ErrorCode::ProfileNotFound))
        })
    }

    pub fn list(&self) -> Result<Vec<Profile>, AppError> {
        self.store.read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, protocol, host, port, user_id, password, ss_method,
                        vmess_security, flow, transport, transport_host, transport_path,
                        grpc_service_name, security, sni, alpn, fingerprint, allow_insecure,
                        reality_public_key, reality_short_id, dedupe_key, sort_order,
                        import_source, created_at, updated_at, last_connected_at, deleted_at
                 FROM profile
                 WHERE deleted_at IS NULL
                 ORDER BY sort_order ASC, created_at ASC",
            )?;
            let iter = stmt.query_map([], map_profile_row)?;
            let mut out = Vec::new();
            for row in iter {
                out.push(row?);
            }
            Ok(out)
        })
    }

    pub fn update(
        &self,
        id: &str,
        spec: &ProfileSpec,
        expected_updated_at: i64,
    ) -> Result<Profile, AppError> {
        validate(spec)?;
        let new_key = dedupe_key(spec);
        let now = self.clock.now_ms();

        self.store.write_tx(|tx| {
            let existing: Option<(i64, i64, String, i64, Option<i64>)> = tx
                .query_row(
                    "SELECT updated_at, sort_order, import_source, created_at, last_connected_at
                     FROM profile
                     WHERE id = ?1 AND deleted_at IS NULL",
                    params![id],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .optional()?;

            let (current_updated_at, sort_order, source_str, created_at, last_connected_at) =
                existing.ok_or_else(|| AppError::new(ErrorCode::ProfileNotFound))?;

            if current_updated_at != expected_updated_at {
                return Err(AppError::new(ErrorCode::StaleEdit));
            }

            let dup: Option<String> = tx
                .query_row(
                    "SELECT id FROM profile
                     WHERE dedupe_key = ?1 AND deleted_at IS NULL AND id != ?2",
                    params![&new_key, id],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(dup_id) = dup {
                return Err(
                    AppError::new(ErrorCode::ProfileDuplicate).with_param("duplicate_of", dup_id)
                );
            }

            tx.execute(
                "UPDATE profile SET
                    name = ?2, protocol = ?3, host = ?4, port = ?5,
                    user_id = ?6, password = ?7, ss_method = ?8, vmess_security = ?9,
                    flow = ?10, transport = ?11, transport_host = ?12, transport_path = ?13,
                    grpc_service_name = ?14, security = ?15, sni = ?16, alpn = ?17,
                    fingerprint = ?18, allow_insecure = ?19, reality_public_key = ?20,
                    reality_short_id = ?21, dedupe_key = ?22, updated_at = ?23
                 WHERE id = ?1 AND deleted_at IS NULL",
                params![
                    id,
                    &spec.name,
                    spec.protocol.as_str(),
                    &spec.host,
                    i64::from(spec.port),
                    &spec.user_id,
                    &spec.password,
                    &spec.ss_method,
                    &spec.vmess_security,
                    &spec.flow,
                    spec.transport.as_str(),
                    &spec.transport_host,
                    &spec.transport_path,
                    &spec.grpc_service_name,
                    spec.security.as_str(),
                    &spec.sni,
                    &spec.alpn,
                    &spec.fingerprint,
                    i64::from(spec.allow_insecure),
                    &spec.reality_public_key,
                    &spec.reality_short_id,
                    &new_key,
                    now,
                ],
            )?;

            append_in_tx(
                tx,
                now,
                &NewAuditEntry {
                    event: AuditEvent::ProfileUpdated,
                    profile_id: Some(id.to_string()),
                    session_id: None,
                    outcome: AuditOutcome::Ok,
                    error_code: None,
                    detail: None,
                },
            )?;

            let import_source = ImportSource::from_db_str(&source_str)?;
            Ok(Profile {
                id: id.to_string(),
                spec: spec.clone(),
                dedupe_key: new_key,
                sort_order,
                import_source,
                created_at,
                updated_at: now,
                last_connected_at,
                deleted_at: None,
            })
        })
    }

    pub fn delete(&self, id: &str) -> Result<(), AppError> {
        let now = self.clock.now_ms();
        self.store.write_tx(|tx| {
            let affected = tx.execute(
                "UPDATE profile SET
                    deleted_at = ?2,
                    updated_at = ?2,
                    user_id = NULL,
                    password = NULL,
                    ss_method = NULL,
                    flow = NULL,
                    reality_public_key = NULL,
                    reality_short_id = NULL,
                    sni = NULL,
                    alpn = NULL,
                    transport_host = NULL,
                    transport_path = NULL,
                    grpc_service_name = NULL
                 WHERE id = ?1 AND deleted_at IS NULL",
                params![id, now],
            )?;

            if affected == 0 {
                return Err(AppError::new(ErrorCode::ProfileNotFound));
            }

            append_in_tx(
                tx,
                now,
                &NewAuditEntry {
                    event: AuditEvent::ProfileDeleted,
                    profile_id: Some(id.to_string()),
                    session_id: None,
                    outcome: AuditOutcome::Ok,
                    error_code: None,
                    detail: None,
                },
            )?;
            Ok(())
        })
    }

    pub fn touch_last_connected(&self, id: &str) -> Result<(), AppError> {
        let now = self.clock.now_ms();
        self.store.write_tx(|tx| {
            let affected = tx.execute(
                "UPDATE profile SET last_connected_at = ?2
                 WHERE id = ?1 AND deleted_at IS NULL",
                params![id, now],
            )?;
            if affected == 0 {
                return Err(AppError::new(ErrorCode::ProfileNotFound));
            }
            Ok(())
        })
    }
}

pub struct ProfileService;

impl ProfileService {
    pub fn delete(
        repo: &ProfileRepo<'_>,
        id: &str,
        manager: &crate::conn::manager::ConnectionManager,
    ) -> Result<(), AppError> {
        let st = manager.status();
        if st.profile_id.as_deref() == Some(id)
            && !matches!(
                st.state,
                crate::state::ConnectionState::Disconnected | crate::state::ConnectionState::Failed
            )
        {
            return Err(AppError::new(ErrorCode::Busy));
        }
        repo.delete(id)
    }
}

fn map_profile_row(row: &Row<'_>) -> rusqlite::Result<Profile> {
    let protocol_s: String = row.get(2)?;
    let transport_s: String = row.get(10)?;
    let security_s: String = row.get(14)?;
    let source_s: String = row.get(23)?;
    let port_i64: i64 = row.get(4)?;
    let allow_insecure_i64: i64 = row.get(18)?;

    let protocol = Protocol::from_db_str(&protocol_s).map_err(|_| {
        rusqlite::Error::InvalidColumnType(2, "protocol".into(), rusqlite::types::Type::Text)
    })?;
    let transport = Transport::from_db_str(&transport_s).map_err(|_| {
        rusqlite::Error::InvalidColumnType(10, "transport".into(), rusqlite::types::Type::Text)
    })?;
    let security = Security::from_db_str(&security_s).map_err(|_| {
        rusqlite::Error::InvalidColumnType(14, "security".into(), rusqlite::types::Type::Text)
    })?;
    let import_source = ImportSource::from_db_str(&source_s).map_err(|_| {
        rusqlite::Error::InvalidColumnType(23, "import_source".into(), rusqlite::types::Type::Text)
    })?;

    Ok(Profile {
        id: row.get(0)?,
        spec: ProfileSpec {
            name: row.get(1)?,
            protocol,
            host: row.get(3)?,
            port: u16::try_from(port_i64).unwrap_or(0),
            user_id: row.get(5)?,
            password: row.get(6)?,
            ss_method: row.get(7)?,
            vmess_security: row.get(8)?,
            flow: row.get(9)?,
            transport,
            transport_host: row.get(11)?,
            transport_path: row.get(12)?,
            grpc_service_name: row.get(13)?,
            security,
            sni: row.get(15)?,
            alpn: row.get(16)?,
            fingerprint: row.get(17)?,
            allow_insecure: allow_insecure_i64 != 0,
            reality_public_key: row.get(19)?,
            reality_short_id: row.get(20)?,
        },
        dedupe_key: row.get(21)?,
        sort_order: row.get(22)?,
        import_source,
        created_at: row.get(24)?,
        updated_at: row.get(25)?,
        last_connected_at: row.get(26)?,
        deleted_at: row.get(27)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditRepo;
    use crate::clock::UuidGen;
    use crate::store::DB_FILE_NAME;
    use std::sync::atomic::{AtomicI64, Ordering};

    struct SeqClock(AtomicI64);

    impl SeqClock {
        fn new(start: i64) -> Self {
            Self(AtomicI64::new(start))
        }
    }

    impl Clock for SeqClock {
        fn now_ms(&self) -> i64 {
            self.0.fetch_add(10, Ordering::SeqCst)
        }
    }

    fn valid_vless_tcp_tls() -> ProfileSpec {
        ProfileSpec {
            name: "Paris VLESS".into(),
            protocol: Protocol::Vless,
            host: "vpn.example.com".into(),
            port: 443,
            user_id: Some("550e8400-e29b-41d4-a716-446655440000".into()),
            password: None,
            ss_method: None,
            vmess_security: None,
            flow: Some("xtls-rprx-vision".into()),
            transport: Transport::Tcp,
            transport_host: None,
            transport_path: None,
            grpc_service_name: None,
            security: Security::Tls,
            sni: Some("vpn.example.com".into()),
            alpn: Some("h2,http/1.1".into()),
            fingerprint: Some("chrome".into()),
            allow_insecure: false,
            reality_public_key: None,
            reality_short_id: None,
        }
    }

    fn valid_reality_pbk() -> String {
        "a".repeat(43)
    }

    #[test]
    fn table_driven_validation_rules() {
        let mut cases: Vec<(&str, ProfileSpec, &str)> = Vec::new();

        let mut s = valid_vless_tcp_tls();
        s.name = "".into();
        cases.push(("empty name", s, "name"));

        let mut s = valid_vless_tcp_tls();
        s.name = "x".repeat(101);
        cases.push(("name > 100", s, "name"));

        let mut s = valid_vless_tcp_tls();
        s.host = "bad host.com".into();
        cases.push(("host whitespace", s, "host"));

        let mut s = valid_vless_tcp_tls();
        s.host = "a".repeat(254);
        cases.push(("host > 253", s, "host"));

        let mut s = valid_vless_tcp_tls();
        s.port = 0;
        cases.push(("port 0", s, "port"));

        let mut s = valid_vless_tcp_tls();
        s.user_id = None;
        cases.push(("vless missing user_id", s, "user_id"));

        let mut s = valid_vless_tcp_tls();
        s.user_id = Some("not-a-uuid".into());
        cases.push(("vless invalid uuid", s, "user_id"));

        let mut s = valid_vless_tcp_tls();
        s.password = Some("leak".into());
        cases.push(("vless with password", s, "password"));

        let mut s = valid_vless_tcp_tls();
        s.protocol = Protocol::Trojan;
        s.user_id = None;
        s.flow = None;
        s.password = None;
        cases.push(("trojan missing password", s, "password"));

        let mut s = valid_vless_tcp_tls();
        s.protocol = Protocol::Shadowsocks;
        s.user_id = None;
        s.flow = None;
        s.password = Some("pw".into());
        s.ss_method = Some("rc4-md5".into());
        cases.push(("ss bad method", s, "ss_method"));

        let mut s = valid_vless_tcp_tls();
        s.flow = Some("xtls-rprx-vision".into());
        s.transport = Transport::Ws;
        cases.push(("flow with ws", s, "flow"));

        let mut s = valid_vless_tcp_tls();
        s.flow = None;
        s.transport = Transport::Ws;
        s.transport_path = Some("no-leading-slash".into());
        cases.push(("ws path without slash", s, "transport_path"));

        let mut s = valid_vless_tcp_tls();
        s.flow = None;
        s.transport = Transport::Tcp;
        s.transport_path = Some("/ws".into());
        cases.push(("tcp with transport_path", s, "transport_path"));

        let mut s = valid_vless_tcp_tls();
        s.flow = None;
        s.security = Security::None;
        s.sni = None;
        s.alpn = None;
        s.fingerprint = None;
        s.allow_insecure = true;
        cases.push(("allow_insecure with none", s, "allow_insecure"));

        let mut s = valid_vless_tcp_tls();
        s.security = Security::Reality;
        s.allow_insecure = false;
        s.reality_public_key = Some("short".into());
        s.reality_short_id = Some("abcd".into());
        cases.push(("reality bad pbk", s, "reality_public_key"));

        let mut s = valid_vless_tcp_tls();
        s.security = Security::Reality;
        s.allow_insecure = false;
        s.reality_public_key = Some(valid_reality_pbk());
        s.reality_short_id = Some("abc".into());
        cases.push(("reality odd-length sid", s, "reality_short_id"));

        for (label, spec, expected_field) in cases {
            let err = validate(&spec).unwrap_err();
            assert_eq!(err.code, ErrorCode::ValidationFailed, "case={label}");
            assert_eq!(
                err.params.get("field").map(String::as_str),
                Some(expected_field),
                "case={label}"
            );
            assert!(
                err.params.get("reason").is_some_and(|r| !r.is_empty()),
                "case={label}"
            );
        }
    }

    #[test]
    fn crud_round_trip_soft_delete_dedupe_and_audit() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap();
        let clock = SeqClock::new(1000);
        let id_gen = UuidGen;
        let repo = ProfileRepo::new(&store, &clock, &id_gen);
        let audit = AuditRepo::new(&store, &clock);

        let canary_uuid = "99999999-8888-4777-8666-555555555555";
        let mut spec = valid_vless_tcp_tls();
        spec.user_id = Some(canary_uuid.into());

        // Create
        let created = repo.create(&spec, ImportSource::Manual).unwrap();
        assert_eq!(created.spec, spec);

        // Duplicate create fails with PROFILE_DUPLICATE
        let dup_err = repo.create(&spec, ImportSource::Text).unwrap_err();
        assert_eq!(dup_err.code, ErrorCode::ProfileDuplicate);
        assert_eq!(
            dup_err.params.get("duplicate_of").map(String::as_str),
            Some(created.id.as_str())
        );

        // Get & List
        let fetched = repo.get(&created.id).unwrap();
        assert_eq!(fetched.id, created.id);
        assert_eq!(repo.list().unwrap().len(), 1);

        // Unknown get -> PROFILE_NOT_FOUND
        let nf = repo.get("unknown-id").unwrap_err();
        assert_eq!(nf.code, ErrorCode::ProfileNotFound);

        // Stale update -> STALE_EDIT
        let stale = repo
            .update(&created.id, &spec, created.updated_at - 1)
            .unwrap_err();
        assert_eq!(stale.code, ErrorCode::StaleEdit);

        // Valid update
        let mut updated_spec = spec.clone();
        updated_spec.name = "Paris Updated".into();
        let updated = repo
            .update(&created.id, &updated_spec, created.updated_at)
            .unwrap();
        assert_eq!(updated.spec.name, "Paris Updated");

        // Touch last connected
        repo.touch_last_connected(&created.id).unwrap();
        assert!(repo.get(&created.id).unwrap().last_connected_at.is_some());

        // Soft delete
        repo.delete(&created.id).unwrap();
        assert!(repo.list().unwrap().is_empty());
        assert_eq!(
            repo.get(&created.id).unwrap_err().code,
            ErrorCode::ProfileNotFound
        );

        // Raw SQL check: secret columns are NULL
        struct DeletedRow {
            deleted_at: Option<i64>,
            user_id: Option<String>,
            password: Option<String>,
            ss_method: Option<String>,
            flow: Option<String>,
            pbk: Option<String>,
            sid: Option<String>,
            sni: Option<String>,
            alpn: Option<String>,
            th: Option<String>,
            tp: Option<String>,
            grpc: Option<String>,
        }
        store
            .read(|conn| {
                let row = conn.query_row(
                    "SELECT deleted_at, user_id, password, ss_method, flow,
                            reality_public_key, reality_short_id, sni, alpn,
                            transport_host, transport_path, grpc_service_name
                     FROM profile WHERE id = ?1",
                    params![&created.id],
                    |r| {
                        Ok(DeletedRow {
                            deleted_at: r.get(0)?,
                            user_id: r.get(1)?,
                            password: r.get(2)?,
                            ss_method: r.get(3)?,
                            flow: r.get(4)?,
                            pbk: r.get(5)?,
                            sid: r.get(6)?,
                            sni: r.get(7)?,
                            alpn: r.get(8)?,
                            th: r.get(9)?,
                            tp: r.get(10)?,
                            grpc: r.get(11)?,
                        })
                    },
                )?;
                assert!(row.deleted_at.is_some());
                assert!(row.user_id.is_none());
                assert!(row.password.is_none());
                assert!(row.ss_method.is_none());
                assert!(row.flow.is_none());
                assert!(row.pbk.is_none());
                assert!(row.sid.is_none());
                assert!(row.sni.is_none());
                assert!(row.alpn.is_none());
                assert!(row.th.is_none());
                assert!(row.tp.is_none());
                assert!(row.grpc.is_none());
                Ok(())
            })
            .unwrap();

        // Re-creation with same dedupe key succeeds after soft delete
        let recreated = repo.create(&spec, ImportSource::Manual).unwrap();
        assert_ne!(recreated.id, created.id);

        // Audit rows exist for create, update, delete and contain no canary_uuid
        let entries = audit.list(10, None).unwrap();
        let events: Vec<AuditEvent> = entries.iter().map(|e| e.event).collect();
        assert!(events.contains(&AuditEvent::ProfileCreated));
        assert!(events.contains(&AuditEvent::ProfileUpdated));
        assert!(events.contains(&AuditEvent::ProfileDeleted));
        for entry in entries {
            assert!(
                !entry.detail.as_deref().unwrap_or("").contains(canary_uuid),
                "audit detail leaked secret"
            );
        }
    }
}
