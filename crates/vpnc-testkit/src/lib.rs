//! Test helpers and fakes for VPN Connect (dev-only).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
