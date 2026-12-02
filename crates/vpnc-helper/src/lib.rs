use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::net::{UnixListener, UnixStream};
use vpnc_core::env::check_engine_version;
use vpnc_core::error::{AppError, ErrorCode};
use vpnc_core::helper_proto::{
    read_frame, write_frame, HelperRequest, HelperResponse, HelperTunnelState, HelperWireHeader,
    HelperWireRequest, DEFAULT_ALLOWED_USERS_PATH, DEFAULT_HELPER_CONFIG_PATH, DEFAULT_SOCKET_PATH,
    PROTOCOL_VERSION,
};
use vpnc_core::redact::redact;

pub type PeerUidFn = Arc<dyn Fn(&UnixStream) -> Result<u32, AppError> + Send + Sync>;

#[derive(Clone)]
pub struct HelperDaemonConfig {
    pub socket_path: PathBuf,
    pub allowed_users_path: PathBuf,
    pub config_path: PathBuf,
    pub require_root_engine_owner: bool,
    pub peer_uid_fn: PeerUidFn,
}

impl HelperDaemonConfig {
    pub fn production() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            allowed_users_path: PathBuf::from(DEFAULT_ALLOWED_USERS_PATH),
            config_path: PathBuf::from(DEFAULT_HELPER_CONFIG_PATH),
            require_root_engine_owner: true,
            peer_uid_fn: Arc::new(default_peer_uid),
        }
    }
}

pub fn default_peer_uid(stream: &UnixStream) -> Result<u32, AppError> {
    #[cfg(unix)]
    {
        let cred = stream.peer_cred().map_err(|e| {
            AppError::new(ErrorCode::HelperUnauthorized)
                .with_param("reason", "peer_cred failed")
                .with_source(e)
        })?;
        Ok(cred.uid())
    }
    #[cfg(not(unix))]
    {
        let _ = stream;
        Err(AppError::new(ErrorCode::EnvUnsupported)
            .with_param("reason", "SO_PEERCRED requires unix"))
    }
}

pub fn parse_helper_toml(contents: &str) -> Result<PathBuf, AppError> {
    for raw_line in contents.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            if key.trim() == "engine_path" {
                let v = val.trim();
                let unquoted = v
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                    .unwrap_or(v)
                    .trim();
                if !unquoted.is_empty() {
                    return Ok(PathBuf::from(unquoted));
                }
            }
        }
    }
    Err(AppError::new(ErrorCode::EngineNotFound).with_param("reason", "missing engine_path"))
}

pub fn validate_engine_path(path: &Path, require_root_owner: bool) -> Result<String, AppError> {
    if !path.is_absolute() {
        return Err(AppError::new(ErrorCode::EngineNotFound)
            .with_param("reason", "engine_path must be absolute"));
    }

    let meta = fs::metadata(path).map_err(|e| {
        AppError::new(ErrorCode::EngineNotFound)
            .with_param("reason", "engine_path does not exist")
            .with_source(e)
    })?;
    if !meta.is_file() {
        return Err(AppError::new(ErrorCode::EngineNotFound)
            .with_param("reason", "engine_path is not a file"));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode();
        if mode & 0o111 == 0 {
            return Err(AppError::new(ErrorCode::EngineNotFound)
                .with_param("reason", "engine_path is not executable"));
        }
        if require_root_owner && meta.uid() != 0 {
            return Err(AppError::new(ErrorCode::EngineNotFound)
                .with_param("reason", "engine_path must be owned by root"));
        }
        if mode & 0o022 != 0 {
            return Err(AppError::new(ErrorCode::EngineNotFound)
                .with_param("reason", "engine_path must not be group/world writable"));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = require_root_owner;
    }

    check_engine_version(path)
}

pub fn load_allowed_users(path: &Path) -> Result<HashSet<u32>, AppError> {
    let mut set = HashSet::new();
    let contents = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(set),
        Err(e) => {
            return Err(AppError::new(ErrorCode::StorageError)
                .with_param("reason", "failed to read allowed_users")
                .with_source(e))
        }
    };

    for raw_line in contents.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(uid) = line.parse::<u32>() {
            set.insert(uid);
        }
    }
    Ok(set)
}

pub fn is_uid_allowed(uid: u32, allowed: &HashSet<u32>) -> bool {
    uid == 0 || allowed.contains(&uid)
}

pub struct HelperServer {
    listener: UnixListener,
    socket_path: PathBuf,
    engine_path: PathBuf,
    engine_version: String,
    allowed_users: Arc<HashSet<u32>>,
    peer_uid_fn: PeerUidFn,
}

impl HelperServer {
    pub fn bind_and_init(cfg: HelperDaemonConfig) -> Result<Self, AppError> {
        let toml_text = fs::read_to_string(&cfg.config_path).map_err(|e| {
            AppError::new(ErrorCode::EngineNotFound)
                .with_param("reason", "failed to read helper.toml")
                .with_source(e)
        })?;
        let engine_path = parse_helper_toml(&toml_text)?;
        let engine_version = validate_engine_path(&engine_path, cfg.require_root_engine_owner)?;
        let allowed_users = Arc::new(load_allowed_users(&cfg.allowed_users_path)?);

        if let Some(parent) = cfg.socket_path.parent() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o755)
                    .create(parent)?;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o755))?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(parent)?;
            }
        }

        if cfg.socket_path.exists() {
            let _ = fs::remove_file(&cfg.socket_path);
        }

        let listener = UnixListener::bind(&cfg.socket_path).map_err(|e| {
            AppError::new(ErrorCode::HelperUnreachable)
                .with_param("reason", "failed to bind helper socket")
                .with_source(e)
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cfg.socket_path, fs::Permissions::from_mode(0o666))?;
        }

        tracing::info!(
            socket = %redact(&cfg.socket_path.display().to_string()),
            engine_version = %engine_version,
            "vpnconnecthelper listening"
        );

        Ok(Self {
            listener,
            socket_path: cfg.socket_path,
            engine_path,
            engine_version,
            allowed_users,
            peer_uid_fn: cfg.peer_uid_fn,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn engine_path(&self) -> &Path {
        &self.engine_path
    }

    pub fn engine_version(&self) -> &str {
        &self.engine_version
    }

    pub async fn run<F: Future<Output = ()>>(self, shutdown: F) -> Result<(), AppError> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!("vpnconnecthelper shutting down");
                    break;
                }
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let allowed = Arc::clone(&self.allowed_users);
                            let peer_uid_fn = Arc::clone(&self.peer_uid_fn);
                            let engine_version = self.engine_version.clone();
                            tokio::spawn(async move {
                                handle_connection(stream, allowed, peer_uid_fn, engine_version).await;
                            });
                        }
                        Err(e) => {
                            tracing::warn!(error = %redact(&e.to_string()), "helper accept error");
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

impl Drop for HelperServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket_path);
    }
}

async fn handle_connection(
    mut stream: UnixStream,
    allowed: Arc<HashSet<u32>>,
    peer_uid_fn: PeerUidFn,
    engine_version: String,
) {
    let uid = match peer_uid_fn(&stream) {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(error = %redact(&e.to_string()), "peer_cred failed");
            return;
        }
    };

    let raw = match read_frame(&mut stream).await {
        Ok(b) => b,
        Err(e) => {
            tracing::debug!(error = %redact(&e.to_string()), "malformed or closed client frame");
            return;
        }
    };

    if !is_uid_allowed(uid, &allowed) {
        tracing::warn!(uid, "unauthorized helper request");
        let resp = error_response(ErrorCode::HelperUnauthorized, None);
        if let Ok(bytes) = serde_json::to_vec(&resp) {
            let _ = write_frame(&mut stream, &bytes).await;
        }
        return;
    }

    let resp = process_request_bytes(&raw, &engine_version);
    if let Ok(bytes) = serde_json::to_vec(&resp) {
        let _ = write_frame(&mut stream, &bytes).await;
    }
}

pub fn process_request_bytes(raw: &[u8], engine_version: &str) -> HelperResponse {
    let hdr: HelperWireHeader = match serde_json::from_slice(raw) {
        Ok(h) => h,
        Err(_) => {
            return error_response(
                ErrorCode::ValidationFailed,
                Some("malformed helper request"),
            );
        }
    };

    if hdr.protocol_version != PROTOCOL_VERSION {
        return error_response(ErrorCode::HelperProtocolMismatch, None);
    }

    let wire: HelperWireRequest = match serde_json::from_slice(raw) {
        Ok(w) => w,
        Err(_) => {
            return error_response(ErrorCode::ValidationFailed, Some("invalid helper command"));
        }
    };

    match wire.request {
        HelperRequest::Hello => {
            tracing::debug!(request_id = %redact(&wire.request_id), "helper hello");
            HelperResponse::Hello {
                protocol_version: PROTOCOL_VERSION,
                helper_version: vpnc_core::VERSION.to_string(),
                engine_version: engine_version.to_string(),
            }
        }
        HelperRequest::Status => {
            tracing::debug!(request_id = %redact(&wire.request_id), "helper status");
            HelperResponse::Status {
                state: HelperTunnelState::Idle,
                profile_id: None,
                since: None,
                tun_name: None,
            }
        }
        HelperRequest::Connect { .. } => {
            tracing::debug!(request_id = %redact(&wire.request_id), "helper connect (stub)");
            error_response(ErrorCode::Internal, Some("not implemented"))
        }
        HelperRequest::Disconnect => {
            tracing::debug!(request_id = %redact(&wire.request_id), "helper disconnect (stub)");
            error_response(ErrorCode::Internal, Some("not implemented"))
        }
        HelperRequest::Repair => {
            tracing::debug!(request_id = %redact(&wire.request_id), "helper repair (stub)");
            error_response(ErrorCode::Internal, Some("not implemented"))
        }
        HelperRequest::Subscribe => {
            tracing::debug!(request_id = %redact(&wire.request_id), "helper subscribe (stub)");
            error_response(ErrorCode::Internal, Some("not implemented"))
        }
    }
}

fn error_response(code: ErrorCode, reason: Option<&str>) -> HelperResponse {
    let mut params = BTreeMap::new();
    if let Some(r) = reason {
        params.insert("reason".to_string(), r.to_string());
    }
    HelperResponse::Error {
        code,
        params,
        retryable: false,
    }
}
