//! Test helpers and fakes for VPN Connect (dev-only).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use vpnc_core::clipboard::{Clipboard, ClipboardImage};
use vpnc_core::conn::backend::{BoxFuture, StartedTunnel, TunnelBackend, Verifier, VerifyOutcome};
use vpnc_core::error::{AppError, ErrorCode};
use vpnc_core::profile::ProfileSpec;
use vpnc_core::ConnectionMode;

pub fn version() -> &'static str {
    vpnc_core::VERSION
}

pub enum FakeClipboard {
    Empty,
    Unavailable,
    Text(String),
    Image(ClipboardImage),
}

impl FakeClipboard {
    pub fn empty() -> Self {
        Self::Empty
    }

    pub fn unavailable() -> Self {
        Self::Unavailable
    }

    pub fn with_text(text: impl Into<String>) -> Self {
        Self::Text(text.into())
    }

    pub fn with_image(image: ClipboardImage) -> Self {
        Self::Image(image)
    }
}

impl Clipboard for FakeClipboard {
    fn read_text(&self) -> Result<Option<String>, AppError> {
        match self {
            FakeClipboard::Unavailable => Err(AppError::new(ErrorCode::ClipboardUnavailable)),
            FakeClipboard::Text(t) => Ok(Some(t.clone())),
            FakeClipboard::Empty | FakeClipboard::Image(_) => Ok(None),
        }
    }

    fn read_image(&self) -> Result<Option<ClipboardImage>, AppError> {
        match self {
            FakeClipboard::Unavailable => Err(AppError::new(ErrorCode::ClipboardUnavailable)),
            FakeClipboard::Image(img) => Ok(Some(img.clone())),
            FakeClipboard::Empty | FakeClipboard::Text(_) => Ok(None),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct ScriptedOutcome {
    pub fail_start: Option<ErrorCode>,
    pub start_delay: Option<Duration>,
    pub fail_stop: bool,
    pub hang_stop: bool,
    pub crash_after: Option<Duration>,
}

#[derive(Debug, Default)]
pub struct FakeBackend {
    mode: Option<ConnectionMode>,
    pub start_calls: AtomicUsize,
    pub stop_calls: AtomicUsize,
    pub live_engines: AtomicUsize,
    pub dirty: AtomicBool,
    pub default_outcome: Mutex<ScriptedOutcome>,
    pub per_profile: Mutex<HashMap<String, ScriptedOutcome>>,
    live_profile: Mutex<Option<String>>,
    exit_tx: Mutex<Option<watch::Sender<Option<Option<i32>>>>>,
    port_to_profile: Mutex<HashMap<u16, String>>,
    next_port: AtomicUsize,
}

impl FakeBackend {
    pub fn new(mode: ConnectionMode) -> Self {
        Self {
            mode: Some(mode),
            next_port: AtomicUsize::new(20000),
            ..Default::default()
        }
    }

    pub fn set_default_outcome(&self, outcome: ScriptedOutcome) {
        *self.default_outcome.lock().unwrap() = outcome;
    }

    pub fn set_profile_outcome(&self, profile_name: &str, outcome: ScriptedOutcome) {
        self.per_profile
            .lock()
            .unwrap()
            .insert(profile_name.to_string(), outcome);
    }

    pub fn live_profile(&self) -> Option<String> {
        self.live_profile.lock().unwrap().clone()
    }

    pub fn profile_for_port(&self, port: u16) -> Option<String> {
        self.port_to_profile.lock().unwrap().get(&port).cloned()
    }

    pub fn trigger_crash(&self) {
        if let Some(tx) = self.exit_tx.lock().unwrap().as_ref() {
            let _ = tx.send(Some(Some(2)));
        }
    }

    fn outcome_for(&self, name: &str) -> ScriptedOutcome {
        if let Some(o) = self.per_profile.lock().unwrap().get(name) {
            return o.clone();
        }
        self.default_outcome.lock().unwrap().clone()
    }
}

impl TunnelBackend for FakeBackend {
    fn mode(&self) -> ConnectionMode {
        self.mode.unwrap_or(ConnectionMode::Proxy)
    }

    fn preflight(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async { Ok(()) })
    }

    fn start(&self, spec: ProfileSpec) -> BoxFuture<'_, Result<StartedTunnel, AppError>> {
        Box::pin(async move {
            self.start_calls.fetch_add(1, Ordering::SeqCst);
            let outcome = self.outcome_for(&spec.name);

            if let Some(delay) = outcome.start_delay {
                tokio::time::sleep(delay).await;
            }
            if let Some(code) = outcome.fail_start {
                return Err(AppError::new(code));
            }

            let port = self.next_port.fetch_add(1, Ordering::SeqCst) as u16;
            self.port_to_profile
                .lock()
                .unwrap()
                .insert(port, spec.name.clone());

            self.live_engines.fetch_add(1, Ordering::SeqCst);
            *self.live_profile.lock().unwrap() = Some(spec.name);

            let (tx, rx) = watch::channel(None);
            *self.exit_tx.lock().unwrap() = Some(tx.clone());

            if let Some(delay) = outcome.crash_after {
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = tx.send(Some(Some(2)));
                });
            }

            Ok(StartedTunnel {
                probe_port: port,
                probe_username: "u".into(),
                probe_password: "p".into(),
                exit_rx: rx,
            })
        })
    }

    fn stop(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            self.stop_calls.fetch_add(1, Ordering::SeqCst);
            let active_name = self.live_profile.lock().unwrap().clone();
            let outcome = active_name
                .as_deref()
                .map(|n| self.outcome_for(n))
                .unwrap_or_else(|| self.default_outcome.lock().unwrap().clone());

            if outcome.hang_stop {
                self.dirty.store(true, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(60)).await;
            }

            if self.live_engines.load(Ordering::SeqCst) > 0 {
                self.live_engines.fetch_sub(1, Ordering::SeqCst);
            }
            *self.live_profile.lock().unwrap() = None;
            *self.exit_tx.lock().unwrap() = None;

            if outcome.fail_stop {
                self.dirty.store(true, Ordering::SeqCst);
                return Err(AppError::new(ErrorCode::TeardownIncomplete));
            }
            Ok(())
        })
    }

    fn verify_clean(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            if self.dirty.load(Ordering::SeqCst) {
                return Err(AppError::new(ErrorCode::TeardownIncomplete));
            }
            Ok(())
        })
    }

    fn repair(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            if self.live_engines.load(Ordering::SeqCst) > 0 {
                self.live_engines.store(0, Ordering::SeqCst);
            }
            *self.live_profile.lock().unwrap() = None;
            *self.exit_tx.lock().unwrap() = None;
            self.dirty.store(false, Ordering::SeqCst);
            Ok(())
        })
    }
}

#[derive(Debug, Default)]
pub struct AlwaysOkVerifier;

impl Verifier for AlwaysOkVerifier {
    fn verify<'a>(
        &'a self,
        _probe_port: u16,
        _username: &'a str,
        _password: &'a str,
    ) -> BoxFuture<'a, Result<VerifyOutcome, AppError>> {
        Box::pin(async { Ok(VerifyOutcome::default()) })
    }
}

pub struct ScriptedVerifier {
    backend: Arc<FakeBackend>,
    per_profile: Mutex<HashMap<String, Result<VerifyOutcome, ErrorCode>>>,
    default_fail: Mutex<Option<ErrorCode>>,
}

impl ScriptedVerifier {
    pub fn new(backend: Arc<FakeBackend>) -> Self {
        Self {
            backend,
            per_profile: Mutex::new(HashMap::new()),
            default_fail: Mutex::new(None),
        }
    }

    pub fn set_default_fail(&self, code: Option<ErrorCode>) {
        *self.default_fail.lock().unwrap() = code;
    }

    pub fn set_profile_result(&self, name: &str, res: Result<VerifyOutcome, ErrorCode>) {
        self.per_profile
            .lock()
            .unwrap()
            .insert(name.to_string(), res);
    }
}

impl Verifier for ScriptedVerifier {
    fn verify<'a>(
        &'a self,
        probe_port: u16,
        _username: &'a str,
        _password: &'a str,
    ) -> BoxFuture<'a, Result<VerifyOutcome, AppError>> {
        Box::pin(async move {
            if let Some(name) = self.backend.profile_for_port(probe_port) {
                if let Some(res) = self.per_profile.lock().unwrap().get(&name).cloned() {
                    return res.map_err(AppError::new);
                }
            }
            if let Some(code) = *self.default_fail.lock().unwrap() {
                return Err(AppError::new(code));
            }
            Ok(VerifyOutcome::default())
        })
    }
}

#[derive(Debug, Clone)]
pub struct MockHttpConfig {
    pub status: u16,
    pub delay: Duration,
    pub drop_connection: bool,
    pub drop_on_requests: Vec<usize>,
    pub body: Vec<u8>,
    pub redirect_hops: usize,
    pub throttle_mbps: Option<f64>,
}

impl Default for MockHttpConfig {
    fn default() -> Self {
        Self {
            status: 204,
            delay: Duration::ZERO,
            drop_connection: false,
            drop_on_requests: Vec::new(),
            body: Vec::new(),
            redirect_hops: 0,
            throttle_mbps: None,
        }
    }
}

pub struct MockHttpServer {
    pub port: u16,
    pub config: Arc<Mutex<MockHttpConfig>>,
    pub requests: Arc<AtomicUsize>,
    pub open_connections: Arc<AtomicUsize>,
    handle: tokio::task::JoinHandle<()>,
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn pace_bytes(
    pacer: &tokio::sync::Mutex<tokio::time::Instant>,
    bytes: usize,
    mbps: Option<f64>,
) {
    let Some(mbps) = mbps else { return };
    if mbps <= 0.0 || bytes == 0 {
        return;
    }
    let dur = Duration::from_secs_f64((bytes as f64 * 8.0) / (mbps * 1_000_000.0));
    let target = {
        let mut next = pacer.lock().await;
        let now = tokio::time::Instant::now();
        if *next < now {
            *next = now;
        }
        *next += dur;
        *next
    };
    tokio::time::sleep_until(target).await;
}

impl MockHttpServer {
    pub async fn start(initial: MockHttpConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = Arc::new(Mutex::new(initial));
        let requests = Arc::new(AtomicUsize::new(0));
        let open_connections = Arc::new(AtomicUsize::new(0));
        let pacer = Arc::new(tokio::sync::Mutex::new(tokio::time::Instant::now()));

        let cfg_clone = Arc::clone(&config);
        let req_clone = Arc::clone(&requests);
        let open_clone = Arc::clone(&open_connections);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let cfg = cfg_clone.lock().unwrap().clone();
                let reqs = Arc::clone(&req_clone);
                let open = Arc::clone(&open_clone);
                let pacer = Arc::clone(&pacer);
                open.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let _conn_guard = ConnGuard(open);
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req_num = reqs.fetch_add(1, Ordering::SeqCst) + 1;

                    if !cfg.delay.is_zero() {
                        tokio::time::sleep(cfg.delay).await;
                    }
                    if cfg.drop_connection || cfg.drop_on_requests.contains(&req_num) {
                        return;
                    }

                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req_str.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");

                    if cfg.redirect_hops > 0 {
                        let hop: usize = path
                            .strip_prefix("/hop/")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        if hop < cfg.redirect_hops {
                            let next = hop + 1;
                            let resp = format!(
                                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/hop/{next}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        }
                    }

                    if path.starts_with("/down") && cfg.status < 400 {
                        let total_len: usize = path
                            .split("bytes=")
                            .nth(1)
                            .and_then(|s| s.split('&').next())
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(100_000_000);
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n"
                        );
                        if stream.write_all(header.as_bytes()).await.is_err() {
                            return;
                        }
                        let chunk = vec![0x55u8; 32 * 1024];
                        let mut sent = 0usize;
                        while sent < total_len {
                            let to_send = (total_len - sent).min(chunk.len());
                            pace_bytes(&pacer, to_send, cfg.throttle_mbps).await;
                            if stream.write_all(&chunk[..to_send]).await.is_err() {
                                return;
                            }
                            sent += to_send;
                        }
                        return;
                    }

                    if path.starts_with("/up") && method == "POST" {
                        if cfg.status >= 400 {
                            let resp = format!(
                                "HTTP/1.1 {} Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                cfg.status
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        }
                        let mut read_buf = vec![0u8; 32 * 1024];
                        loop {
                            match stream.read(&mut read_buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(m) => {
                                    pace_bytes(&pacer, m, cfg.throttle_mbps).await;
                                }
                            }
                        }
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                        return;
                    }

                    let header = format!(
                        "HTTP/1.1 {} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        cfg.status,
                        cfg.body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    if !cfg.body.is_empty() {
                        let _ = stream.write_all(&cfg.body).await;
                    }
                });
            }
        });

        Self {
            port,
            config,
            requests,
            open_connections,
            handle,
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.port, path)
    }

    pub fn request_count(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    pub fn open_connections(&self) -> usize {
        self.open_connections.load(Ordering::SeqCst)
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[derive(Debug, Default)]
pub struct FakeNetworkGuard {
    pub snapshot_calls: AtomicUsize,
    pub diff_calls: AtomicUsize,
    pub restore_calls: AtomicUsize,
    pub cleanup_stale_calls: AtomicUsize,
    pub dirty: AtomicBool,
    pub fail_restore: AtomicBool,
}

impl FakeNetworkGuard {
    pub fn new() -> Self {
        Self::default()
    }
}

impl vpnc_core::netguard::NetworkGuard for FakeNetworkGuard {
    fn snapshot(
        &self,
    ) -> vpnc_core::netguard::BoxFuture<'_, Result<vpnc_core::netguard::NetworkSnapshot, AppError>>
    {
        Box::pin(async move {
            self.snapshot_calls.fetch_add(1, Ordering::SeqCst);
            Ok(vpnc_core::netguard::NetworkSnapshot {
                interfaces: vec!["lo".to_string(), "eth0".to_string()],
                ..Default::default()
            })
        })
    }

    fn diff<'a>(
        &'a self,
        _snap: &'a vpnc_core::netguard::NetworkSnapshot,
    ) -> vpnc_core::netguard::BoxFuture<'a, Result<Vec<vpnc_core::netguard::Difference>, AppError>>
    {
        Box::pin(async move {
            self.diff_calls.fetch_add(1, Ordering::SeqCst);
            if self.dirty.load(Ordering::SeqCst) {
                Ok(vec![vpnc_core::netguard::Difference {
                    category: "interface".to_string(),
                    detail: "vpnc0 still present".to_string(),
                }])
            } else {
                Ok(Vec::new())
            }
        })
    }

    fn restore<'a>(
        &'a self,
        _snap: &'a vpnc_core::netguard::NetworkSnapshot,
    ) -> vpnc_core::netguard::BoxFuture<'a, Result<(), AppError>> {
        Box::pin(async move {
            self.restore_calls.fetch_add(1, Ordering::SeqCst);
            if !self.fail_restore.load(Ordering::SeqCst) {
                self.dirty.store(false, Ordering::SeqCst);
            }
            Ok(())
        })
    }

    fn cleanup_stale(&self) -> vpnc_core::netguard::BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            self.cleanup_stale_calls.fetch_add(1, Ordering::SeqCst);
            if !self.fail_restore.load(Ordering::SeqCst) {
                self.dirty.store(false, Ordering::SeqCst);
            }
            Ok(())
        })
    }
}
