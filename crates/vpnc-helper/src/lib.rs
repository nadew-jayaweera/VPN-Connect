use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, Mutex};
use tokio::task::JoinHandle;
use tokio::time::{sleep, Instant};
use vpnc_core::engine::config::{
    build as build_engine_config, remove_config, write_config_to_path, BuildOptions,
    DEFAULT_TUN_NAME,
};
use vpnc_core::engine::runner::{
    matches_live_process, proc_exists, read_proc_start_time, send_group_sigkill,
    send_group_sigterm, EngineProcess, EngineRunner, PidFile, RunnerOptions, DEFAULT_STOP_GRACE,
    PID_FILE_NAME,
};
use vpnc_core::env::check_engine_version;
use vpnc_core::error::{AppError, ErrorCode};
use vpnc_core::helper_proto::{
    read_frame, write_frame, HelperEvent, HelperRequest, HelperResponse, HelperTunnelState,
    HelperWireHeader, HelperWireRequest, DEFAULT_ALLOWED_USERS_PATH, DEFAULT_HELPER_CONFIG_PATH,
    DEFAULT_SOCKET_DIR, DEFAULT_SOCKET_PATH, PROTOCOL_VERSION,
};
use vpnc_core::netguard::{LinuxNetworkGuard, NetworkGuard, NetworkSnapshot};
use vpnc_core::paths::ensure_dir_0700;
use vpnc_core::redact::redact;
use vpnc_core::ConnectionMode;

pub const DEFAULT_STATE_FILE_NAME: &str = "state.json";
pub const DEFAULT_SESSION_DIR_NAME: &str = "session";
pub const SESSION_CONFIG_FILE_NAME: &str = "config.json";

pub mod installer;

pub type PeerUidFn = Arc<dyn Fn(&UnixStream) -> Result<u32, AppError> + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperStateFile {
    pub pid: u32,
    pub start_time_ticks: u64,
    pub engine_path: String,
    pub tun_name: String,
    pub snapshot: NetworkSnapshot,
    pub owner_uid: u32,
    pub session_id: String,
    pub config_path: String,
}

#[derive(Clone)]
pub struct HelperDaemonConfig {
    pub socket_path: PathBuf,
    pub allowed_users_path: PathBuf,
    pub config_path: PathBuf,
    pub state_path: PathBuf,
    pub session_dir: PathBuf,
    pub require_root_engine_owner: bool,
    pub check_tun_ready: bool,
    pub peer_uid_fn: PeerUidFn,
    pub network_guard: Arc<dyn NetworkGuard>,
}

impl HelperDaemonConfig {
    pub fn production() -> Self {
        let run_dir = PathBuf::from(DEFAULT_SOCKET_DIR);
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            allowed_users_path: PathBuf::from(DEFAULT_ALLOWED_USERS_PATH),
            config_path: PathBuf::from(DEFAULT_HELPER_CONFIG_PATH),
            state_path: run_dir.join(DEFAULT_STATE_FILE_NAME),
            session_dir: run_dir.join(DEFAULT_SESSION_DIR_NAME),
            require_root_engine_owner: true,
            check_tun_ready: true,
            peer_uid_fn: Arc::new(default_peer_uid),
            network_guard: Arc::new(LinuxNetworkGuard::default()),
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

struct HelperSession {
    state: HelperTunnelState,
    owner_uid: Option<u32>,
    session_id: Option<String>,
    probe_port: Option<u16>,
    since: Option<i64>,
    tun_name: Option<String>,
    snapshot: Option<NetworkSnapshot>,
    config_path: Option<PathBuf>,
    process: Option<EngineProcess>,
    exit_watcher: Option<JoinHandle<()>>,
}

impl HelperSession {
    fn idle() -> Self {
        Self {
            state: HelperTunnelState::Idle,
            owner_uid: None,
            session_id: None,
            probe_port: None,
            since: None,
            tun_name: None,
            snapshot: None,
            config_path: None,
            process: None,
            exit_watcher: None,
        }
    }
}

struct SharedState {
    engine_path: PathBuf,
    engine_version: String,
    state_path: PathBuf,
    session_dir: PathBuf,
    check_tun_ready: bool,
    allowed_users: HashSet<u32>,
    peer_uid_fn: PeerUidFn,
    network_guard: Arc<dyn NetworkGuard>,
    session: Mutex<HelperSession>,
    events: broadcast::Sender<HelperEvent>,
}

pub struct HelperServer {
    listener: UnixListener,
    socket_path: PathBuf,
    shared: Arc<SharedState>,
}

impl HelperServer {
    pub async fn bind_and_init(cfg: HelperDaemonConfig) -> Result<Self, AppError> {
        let toml_text = fs::read_to_string(&cfg.config_path).map_err(|e| {
            AppError::new(ErrorCode::EngineNotFound)
                .with_param("reason", "failed to read helper.toml")
                .with_source(e)
        })?;
        let engine_path = parse_helper_toml(&toml_text)?;
        let engine_version = validate_engine_path(&engine_path, cfg.require_root_engine_owner)?;
        let allowed_users = load_allowed_users(&cfg.allowed_users_path)?;

        // If a stale state file exists from a previous crash/kill, clean up before accepting commands.
        if cfg.state_path.exists() {
            tracing::warn!(
                state_path = %redact(&cfg.state_path.display().to_string()),
                "stale helper state file detected at startup; running cleanup"
            );
            cleanup_from_state_file(&cfg.state_path, &cfg.session_dir, &*cfg.network_guard).await;
        }
        let _ = EngineRunner::cleanup_orphan(&cfg.session_dir).await;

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

        let (events, _) = broadcast::channel(64);
        let shared = Arc::new(SharedState {
            engine_path,
            engine_version,
            state_path: cfg.state_path,
            session_dir: cfg.session_dir,
            check_tun_ready: cfg.check_tun_ready,
            allowed_users,
            peer_uid_fn: cfg.peer_uid_fn,
            network_guard: cfg.network_guard,
            session: Mutex::new(HelperSession::idle()),
            events,
        });

        Ok(Self {
            listener,
            socket_path: cfg.socket_path,
            shared,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn engine_path(&self) -> &Path {
        &self.shared.engine_path
    }

    pub fn engine_version(&self) -> &str {
        &self.shared.engine_version
    }

    pub async fn run<F: Future<Output = ()>>(self, shutdown: F) -> Result<(), AppError> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!("vpnconnecthelper shutting down");
                    let _ = teardown_active(&self.shared, None).await;
                    break;
                }
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let shared = Arc::clone(&self.shared);
                            tokio::spawn(async move {
                                handle_connection(stream, shared).await;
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

async fn handle_connection(mut stream: UnixStream, shared: Arc<SharedState>) {
    let uid = match (shared.peer_uid_fn)(&stream) {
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

    if !is_uid_allowed(uid, &shared.allowed_users) {
        tracing::warn!(uid, "unauthorized helper request");
        let resp = error_response(ErrorCode::HelperUnauthorized, None);
        if let Ok(bytes) = serde_json::to_vec(&resp) {
            let _ = write_frame(&mut stream, &bytes).await;
        }
        return;
    }

    let hdr: HelperWireHeader = match serde_json::from_slice(&raw) {
        Ok(h) => h,
        Err(_) => {
            let resp = error_response(
                ErrorCode::ValidationFailed,
                Some("malformed helper request"),
            );
            if let Ok(bytes) = serde_json::to_vec(&resp) {
                let _ = write_frame(&mut stream, &bytes).await;
            }
            return;
        }
    };

    if hdr.protocol_version != PROTOCOL_VERSION {
        let resp = error_response(ErrorCode::HelperProtocolMismatch, None);
        if let Ok(bytes) = serde_json::to_vec(&resp) {
            let _ = write_frame(&mut stream, &bytes).await;
        }
        return;
    }

    let wire: HelperWireRequest = match serde_json::from_slice(&raw) {
        Ok(w) => w,
        Err(_) => {
            let resp = error_response(ErrorCode::ValidationFailed, Some("invalid helper command"));
            if let Ok(bytes) = serde_json::to_vec(&resp) {
                let _ = write_frame(&mut stream, &bytes).await;
            }
            return;
        }
    };

    if matches!(wire.request, HelperRequest::Subscribe) {
        let mut rx = shared.events.subscribe();
        if let Ok(ack) = serde_json::to_vec(&HelperResponse::Ok) {
            if write_frame(&mut stream, &ack).await.is_err() {
                return;
            }
        }
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    if let Ok(bytes) = serde_json::to_vec(&ev) {
                        if write_frame(&mut stream, &bytes).await.is_err() {
                            break;
                        }
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
        return;
    }

    let resp = dispatch_request(&shared, uid, wire).await;
    if let Ok(bytes) = serde_json::to_vec(&resp) {
        let _ = write_frame(&mut stream, &bytes).await;
    }
}

async fn dispatch_request(
    shared: &Arc<SharedState>,
    uid: u32,
    wire: HelperWireRequest,
) -> HelperResponse {
    match wire.request {
        HelperRequest::Hello => {
            tracing::debug!(request_id = %redact(&wire.request_id), "helper hello");
            HelperResponse::Hello {
                protocol_version: PROTOCOL_VERSION,
                helper_version: vpnc_core::VERSION.to_string(),
                engine_version: shared.engine_version.clone(),
            }
        }
        HelperRequest::Status => {
            tracing::debug!(request_id = %redact(&wire.request_id), "helper status");
            let guard = shared.session.lock().await;
            HelperResponse::Status {
                state: guard.state,
                profile_id: None,
                session_id: guard.session_id.clone(),
                owner_uid: guard.owner_uid,
                probe_port: guard.probe_port,
                since: guard.since,
                tun_name: guard.tun_name.clone(),
            }
        }
        HelperRequest::Connect {
            spec,
            probe_port,
            probe_username,
            probe_password,
            session_id,
            tun_name,
        } => {
            tracing::info!(
                request_id = %redact(&wire.request_id),
                uid,
                session_id = %redact(&session_id),
                "helper connect"
            );
            handle_connect(
                shared,
                uid,
                *spec,
                probe_port,
                probe_username,
                probe_password,
                session_id,
                tun_name.unwrap_or_else(|| DEFAULT_TUN_NAME.to_string()),
            )
            .await
        }
        HelperRequest::Disconnect => {
            tracing::info!(request_id = %redact(&wire.request_id), uid, "helper disconnect");
            handle_disconnect(shared, uid).await
        }
        HelperRequest::Repair => {
            tracing::info!(request_id = %redact(&wire.request_id), uid, "helper repair");
            handle_repair(shared).await
        }
        HelperRequest::Subscribe => HelperResponse::Ok,
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_connect(
    shared: &Arc<SharedState>,
    uid: u32,
    spec: vpnc_core::ProfileSpec,
    probe_port: u16,
    probe_username: String,
    probe_password: String,
    session_id: String,
    tun_name: String,
) -> HelperResponse {
    {
        let mut sess = shared.session.lock().await;
        if matches!(
            sess.state,
            HelperTunnelState::Starting | HelperTunnelState::Running | HelperTunnelState::Stopping
        ) || shared.state_path.exists()
        {
            return error_response(ErrorCode::Busy, Some("tunnel already active"));
        }
        sess.state = HelperTunnelState::Starting;
    }
    emit_state(shared, HelperTunnelState::Starting, None);

    let snapshot = match shared.network_guard.snapshot().await {
        Ok(s) => s,
        Err(e) => {
            reset_failed(shared, e.code).await;
            return app_err_to_resp(&e);
        }
    };

    let cfg = match build_engine_config(
        &spec,
        &BuildOptions {
            mode: ConnectionMode::Tun,
            proxy_port: 0,
            probe_port,
            probe_username,
            probe_password,
            tun_name: tun_name.clone(),
        },
    ) {
        Ok(c) => c,
        Err(e) => {
            reset_failed(shared, e.code).await;
            return app_err_to_resp(&e);
        }
    };

    let config_path = shared.session_dir.join(SESSION_CONFIG_FILE_NAME);
    if let Err(e) = write_config_to_path(&config_path, &cfg) {
        reset_failed(shared, e.code).await;
        return app_err_to_resp(&e);
    }

    let mut runner_opts = RunnerOptions::new(
        shared.engine_path.clone(),
        config_path.clone(),
        shared.session_dir.clone(),
        probe_port,
    );
    if shared.check_tun_ready {
        runner_opts.tun_name = Some(tun_name.clone());
    }

    let process = match EngineRunner::start(runner_opts).await {
        Ok(p) => p,
        Err(e) => {
            let _ = remove_config(&config_path);
            let _ = shared.network_guard.restore(&snapshot).await;
            reset_failed(shared, e.code).await;
            return app_err_to_resp(&e);
        }
    };

    let pid = process.pid();
    let start_time_ticks = read_proc_start_time(pid).unwrap_or(0);
    let state_file = HelperStateFile {
        pid,
        start_time_ticks,
        engine_path: shared.engine_path.display().to_string(),
        tun_name: tun_name.clone(),
        snapshot: snapshot.clone(),
        owner_uid: uid,
        session_id: session_id.clone(),
        config_path: config_path.display().to_string(),
    };
    if let Err(e) = write_state_file(&shared.state_path, &state_file) {
        let mut p = process;
        let _ = p.stop().await;
        let _ = shared.network_guard.restore(&snapshot).await;
        reset_failed(shared, e.code).await;
        return app_err_to_resp(&e);
    }

    let mut exit_rx = process.exit_receiver();
    let shared_for_watch = Arc::clone(shared);
    let watcher = tokio::spawn(async move {
        loop {
            let exited = *exit_rx.borrow();
            if let Some(code) = exited {
                let _ = shared_for_watch
                    .events
                    .send(HelperEvent::EngineExited { exit_code: code });
                let _ = teardown_active(&shared_for_watch, Some(ErrorCode::EngineCrashed)).await;
                break;
            }
            if exit_rx.changed().await.is_err() {
                break;
            }
        }
    });

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    {
        let mut sess = shared.session.lock().await;
        sess.state = HelperTunnelState::Running;
        sess.owner_uid = Some(uid);
        sess.session_id = Some(session_id);
        sess.probe_port = Some(probe_port);
        sess.since = Some(now_ms);
        sess.tun_name = Some(tun_name.clone());
        sess.snapshot = Some(snapshot);
        sess.config_path = Some(config_path);
        sess.process = Some(process);
        sess.exit_watcher = Some(watcher);
    }

    emit_state(shared, HelperTunnelState::Running, None);
    HelperResponse::Connected {
        tun_name,
        probe_port,
    }
}

async fn handle_disconnect(shared: &Arc<SharedState>, uid: u32) -> HelperResponse {
    {
        let sess = shared.session.lock().await;
        if let Some(owner) = sess.owner_uid {
            if uid != 0 && uid != owner {
                return error_response(
                    ErrorCode::HelperUnauthorized,
                    Some("only tunnel owner or root may disconnect"),
                );
            }
        }
        if sess.state == HelperTunnelState::Idle && sess.process.is_none() {
            return HelperResponse::Ok;
        }
    }

    match teardown_active(shared, None).await {
        Ok(()) => HelperResponse::Ok,
        Err(e) => app_err_to_resp(&e),
    }
}

async fn handle_repair(shared: &Arc<SharedState>) -> HelperResponse {
    let mut sess = shared.session.lock().await;
    if let Some(w) = sess.exit_watcher.take() {
        w.abort();
    }
    if let Some(mut proc) = sess.process.take() {
        let _ = proc.stop().await;
    }
    if let Some(ref cfg_path) = sess.config_path {
        let _ = remove_config(cfg_path);
    }
    let _ = remove_config(&shared.session_dir.join(SESSION_CONFIG_FILE_NAME));
    let _ = fs::remove_file(&shared.state_path);

    if let Err(e) = shared.network_guard.cleanup_stale().await {
        sess.state = HelperTunnelState::Failed;
        emit_state(shared, HelperTunnelState::Failed, Some(e.code));
        return app_err_to_resp(&e);
    }
    if let Some(ref snap) = sess.snapshot {
        if let Err(e) = shared.network_guard.restore(snap).await {
            sess.state = HelperTunnelState::Failed;
            emit_state(shared, HelperTunnelState::Failed, Some(e.code));
            return app_err_to_resp(&e);
        }
        match shared.network_guard.diff(snap).await {
            Ok(d) if !d.is_empty() => {
                sess.state = HelperTunnelState::Failed;
                emit_state(
                    shared,
                    HelperTunnelState::Failed,
                    Some(ErrorCode::TeardownIncomplete),
                );
                return error_response(
                    ErrorCode::TeardownIncomplete,
                    Some("network diff non-empty"),
                );
            }
            Err(e) => {
                sess.state = HelperTunnelState::Failed;
                emit_state(shared, HelperTunnelState::Failed, Some(e.code));
                return app_err_to_resp(&e);
            }
            Ok(_) => {}
        }
    }

    *sess = HelperSession::idle();
    emit_state(shared, HelperTunnelState::Idle, None);
    HelperResponse::Ok
}

async fn teardown_active(
    shared: &Arc<SharedState>,
    crash_code: Option<ErrorCode>,
) -> Result<(), AppError> {
    let mut sess = shared.session.lock().await;
    if sess.state == HelperTunnelState::Idle && sess.process.is_none() {
        return Ok(());
    }
    sess.state = HelperTunnelState::Stopping;
    if crash_code.is_none() {
        if let Some(w) = sess.exit_watcher.take() {
            w.abort();
        }
    } else {
        sess.exit_watcher = None;
    }

    if let Some(mut proc) = sess.process.take() {
        let _ = proc.stop().await;
    }
    if let Some(ref cfg_path) = sess.config_path {
        let _ = remove_config(cfg_path);
    }
    let _ = remove_config(&shared.session_dir.join(SESSION_CONFIG_FILE_NAME));
    let _ = fs::remove_file(&shared.state_path);

    let snap = sess.snapshot.clone();
    if let Some(ref s) = snap {
        let diffs = shared.network_guard.diff(s).await?;
        if !diffs.is_empty() {
            shared.network_guard.restore(s).await?;
            let diffs2 = shared.network_guard.diff(s).await?;
            if !diffs2.is_empty() {
                sess.state = HelperTunnelState::Failed;
                emit_state(
                    shared,
                    HelperTunnelState::Failed,
                    Some(ErrorCode::TeardownIncomplete),
                );
                return Err(AppError::new(ErrorCode::TeardownIncomplete)
                    .with_param("reason", "network state differs after restore"));
            }
        }
    }

    let final_state = if crash_code.is_some() {
        HelperTunnelState::Failed
    } else {
        HelperTunnelState::Idle
    };
    *sess = HelperSession::idle();
    sess.state = final_state;
    sess.snapshot = snap;
    emit_state(shared, final_state, crash_code);
    Ok(())
}

async fn reset_failed(shared: &Arc<SharedState>, code: ErrorCode) {
    let mut sess = shared.session.lock().await;
    sess.state = HelperTunnelState::Failed;
    emit_state(shared, HelperTunnelState::Failed, Some(code));
}

fn emit_state(shared: &Arc<SharedState>, state: HelperTunnelState, error_code: Option<ErrorCode>) {
    let _ = shared
        .events
        .send(HelperEvent::StateChanged { state, error_code });
}

async fn cleanup_from_state_file(
    state_path: &Path,
    session_dir: &Path,
    network_guard: &dyn NetworkGuard,
) {
    let parsed = fs::read_to_string(state_path)
        .ok()
        .and_then(|s| serde_json::from_str::<HelperStateFile>(&s).ok());

    if let Some(ref st) = parsed {
        let pidfile = PidFile {
            pid: st.pid,
            start_time_ticks: st.start_time_ticks,
            engine_path: st.engine_path.clone(),
        };
        if matches_live_process(&pidfile) {
            send_group_sigterm(st.pid);
            let deadline = Instant::now() + DEFAULT_STOP_GRACE;
            while Instant::now() < deadline && proc_exists(st.pid) {
                sleep(Duration::from_millis(50)).await;
            }
            if proc_exists(st.pid) {
                send_group_sigkill(st.pid);
                let kill_deadline = Instant::now() + DEFAULT_STOP_GRACE;
                while Instant::now() < kill_deadline && proc_exists(st.pid) {
                    sleep(Duration::from_millis(50)).await;
                }
            }
        }
        let _ = remove_config(Path::new(&st.config_path));
    }

    let _ = remove_config(&session_dir.join(SESSION_CONFIG_FILE_NAME));
    let _ = fs::remove_file(session_dir.join(PID_FILE_NAME));
    let _ = network_guard.cleanup_stale().await;
    if let Some(ref st) = parsed {
        let _ = network_guard.restore(&st.snapshot).await;
    }
    let _ = fs::remove_file(state_path);
}

fn write_state_file(path: &Path, state: &HelperStateFile) -> Result<(), AppError> {
    if let Some(parent) = path.parent() {
        ensure_dir_0700(parent)?;
    }
    let json = serde_json::to_string_pretty(state)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(json.as_bytes())?;
        f.flush()?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        f.write_all(json.as_bytes())?;
        f.flush()?;
    }
    Ok(())
}

fn app_err_to_resp(e: &AppError) -> HelperResponse {
    HelperResponse::Error {
        code: e.code,
        params: e.params.clone(),
        retryable: e.retryable,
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
