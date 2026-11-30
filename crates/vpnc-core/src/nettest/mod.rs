pub mod ping;
pub mod speed;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{broadcast, watch};

use crate::audit::{AuditEvent, AuditOutcome, AuditRepo, NewAuditEntry};
use crate::clock::{Clock, IdGen};
use crate::conn::manager::{ConnectionManager, ConnectionStatus};
use crate::error::{AppError, ErrorCode};
use crate::settings::SettingsRepo;
use crate::state::ConnectionState;
use crate::store::Store;
use crate::test_result::{TestKind, TestResult, TestResultRepo};

#[derive(Debug, Clone, PartialEq)]
pub struct TestProgress {
    pub kind: TestKind,
    pub completed: u32,
    pub total: u32,
    pub last_sample_ms: Option<f64>,
}

#[derive(Clone)]
pub struct CancelToken {
    rx: watch::Receiver<bool>,
}

impl CancelToken {
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    pub async fn cancelled(&mut self) {
        while !*self.rx.borrow() {
            if self.rx.changed().await.is_err() {
                break;
            }
        }
    }
}

pub struct TestContext {
    pub store: Arc<Store>,
    pub clock: Arc<dyn Clock>,
    pub id_gen: Arc<dyn IdGen>,
    pub probe_url: String,
    pub through_tunnel: bool,
    pub session_id: Option<String>,
    pub probe_creds: Option<(u16, String, String)>,
    pub status_rx: Option<watch::Receiver<ConnectionStatus>>,
    pub progress_tx: broadcast::Sender<TestProgress>,
}

pub struct TestRunner {
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    id_gen: Arc<dyn IdGen>,
    manager: Option<ConnectionManager>,
    active_cancel: Mutex<Option<watch::Sender<bool>>>,
    progress_tx: broadcast::Sender<TestProgress>,
    pub ping_sample_delay: Duration,
    pub ping_sample_timeout: Duration,
}

impl TestRunner {
    pub fn new(
        store: Arc<Store>,
        clock: Arc<dyn Clock>,
        id_gen: Arc<dyn IdGen>,
        manager: Option<ConnectionManager>,
    ) -> Self {
        let (progress_tx, _) = broadcast::channel(32);
        Self {
            store,
            clock,
            id_gen,
            manager,
            active_cancel: Mutex::new(None),
            progress_tx,
            ping_sample_delay: ping::DEFAULT_PING_INTERVAL,
            ping_sample_timeout: ping::DEFAULT_PING_TIMEOUT,
        }
    }

    pub fn subscribe_progress(&self) -> broadcast::Receiver<TestProgress> {
        self.progress_tx.subscribe()
    }

    pub fn cancel(&self) {
        if let Ok(guard) = self.active_cancel.lock() {
            if let Some(ref tx) = *guard {
                let _ = tx.send(true);
            }
        }
    }

    pub async fn run_ping(&self, require_tunnel: bool) -> Result<TestResult, AppError> {
        let cancel_rx = {
            let mut guard = self
                .active_cancel
                .lock()
                .map_err(|_| AppError::new(ErrorCode::Internal))?;
            if guard.is_some() {
                return Err(AppError::new(ErrorCode::TestRunning));
            }
            let (tx, rx) = watch::channel(false);
            *guard = Some(tx);
            rx
        };

        struct ClearGuard<'a>(&'a Mutex<Option<watch::Sender<bool>>>);
        impl Drop for ClearGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut g) = self.0.lock() {
                    *g = None;
                }
            }
        }
        let _clear = ClearGuard(&self.active_cancel);

        let (through_tunnel, session_id, probe_creds, status_rx) = match &self.manager {
            Some(mgr) => {
                let st = mgr.status();
                if st.state == ConnectionState::Connected {
                    (
                        true,
                        st.session_id,
                        mgr.probe_credentials(),
                        Some(mgr.subscribe()),
                    )
                } else if require_tunnel {
                    return Err(AppError::new(ErrorCode::NotConnected));
                } else {
                    (false, None, None, None)
                }
            }
            None => {
                if require_tunnel {
                    return Err(AppError::new(ErrorCode::NotConnected));
                }
                (false, None, None, None)
            }
        };

        let probe_url = SettingsRepo::new(&self.store, self.clock.as_ref()).get("probe_url")?;
        let ctx = TestContext {
            store: Arc::clone(&self.store),
            clock: Arc::clone(&self.clock),
            id_gen: Arc::clone(&self.id_gen),
            probe_url,
            through_tunnel,
            session_id: session_id.clone(),
            probe_creds,
            status_rx,
            progress_tx: self.progress_tx.clone(),
        };

        let cancel = CancelToken { rx: cancel_rx };
        let opts = ping::PingOptions {
            sample_delay: self.ping_sample_delay,
            sample_timeout: self.ping_sample_timeout,
        };

        let res = ping::run_ping(&ctx, cancel, &opts).await;

        match &res {
            Ok(row) => {
                let _ = TestResultRepo::new(&self.store).insert(row);
                let _ = AuditRepo::new(&self.store, self.clock.as_ref()).append(&NewAuditEntry {
                    event: AuditEvent::TestRun,
                    profile_id: None,
                    session_id: row.session_id.clone(),
                    outcome: if row.ok {
                        AuditOutcome::Ok
                    } else {
                        AuditOutcome::Error
                    },
                    error_code: row.error_code.clone(),
                    detail: Some("ping".to_string()),
                });
            }
            Err(err) => {
                // Rule 15: cancelled/aborted runs are never stored with ok = 1.
                if err.code == ErrorCode::TestAbortedDisconnected {
                    let now = self.clock.now_ms();
                    let row = TestResult {
                        id: self.id_gen.next_id(),
                        session_id: session_id.clone(),
                        kind: TestKind::Ping,
                        started_at: now,
                        finished_at: now,
                        through_tunnel,
                        ok: false,
                        error_code: Some(err.code.as_str().to_string()),
                        ping_median_ms: None,
                        ping_min_ms: None,
                        ping_max_ms: None,
                        ping_loss_percent: None,
                        download_mbps: None,
                        upload_mbps: None,
                        bytes_transferred: None,
                    };
                    let _ = TestResultRepo::new(&self.store).insert(&row);
                }
                let _ = AuditRepo::new(&self.store, self.clock.as_ref()).append(&NewAuditEntry {
                    event: AuditEvent::TestRun,
                    profile_id: None,
                    session_id,
                    outcome: AuditOutcome::Error,
                    error_code: Some(err.code.as_str().to_string()),
                    detail: Some("ping".to_string()),
                });
            }
        }

        res
    }

    pub async fn run_speed(&self, require_tunnel: bool) -> Result<TestResult, AppError> {
        let (dl_url, ul_url, cap_mib) = {
            let settings = SettingsRepo::new(&self.store, self.clock.as_ref());
            let dl = settings.get("speed_download_url")?;
            let ul = settings.get("speed_upload_url")?;
            let cap: u64 = settings.get("speed_data_cap_mib")?.parse().map_err(|_| {
                AppError::new(ErrorCode::SettingInvalid).with_param("key", "speed_data_cap_mib")
            })?;
            (dl, ul, cap)
        };
        let opts = speed::SpeedOptions::with_urls(dl_url, ul_url, cap_mib);
        self.run_speed_with_options(require_tunnel, &opts).await
    }

    pub async fn run_speed_with_options(
        &self,
        require_tunnel: bool,
        opts: &speed::SpeedOptions,
    ) -> Result<TestResult, AppError> {
        let cancel_rx = {
            let mut guard = self
                .active_cancel
                .lock()
                .map_err(|_| AppError::new(ErrorCode::Internal))?;
            if guard.is_some() {
                return Err(AppError::new(ErrorCode::TestRunning));
            }
            let (tx, rx) = watch::channel(false);
            *guard = Some(tx);
            rx
        };

        struct ClearGuard<'a>(&'a Mutex<Option<watch::Sender<bool>>>);
        impl Drop for ClearGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut g) = self.0.lock() {
                    *g = None;
                }
            }
        }
        let _clear = ClearGuard(&self.active_cancel);

        let (through_tunnel, session_id, probe_creds, status_rx) = match &self.manager {
            Some(mgr) => {
                let st = mgr.status();
                if st.state == ConnectionState::Connected {
                    (
                        true,
                        st.session_id,
                        mgr.probe_credentials(),
                        Some(mgr.subscribe()),
                    )
                } else if require_tunnel {
                    return Err(AppError::new(ErrorCode::NotConnected));
                } else {
                    (false, None, None, None)
                }
            }
            None => {
                if require_tunnel {
                    return Err(AppError::new(ErrorCode::NotConnected));
                }
                (false, None, None, None)
            }
        };

        let ctx = TestContext {
            store: Arc::clone(&self.store),
            clock: Arc::clone(&self.clock),
            id_gen: Arc::clone(&self.id_gen),
            probe_url: opts.download_url.clone(),
            through_tunnel,
            session_id: session_id.clone(),
            probe_creds,
            status_rx,
            progress_tx: self.progress_tx.clone(),
        };

        let cancel = CancelToken { rx: cancel_rx };
        let mut res = speed::run_speed(&ctx, cancel, opts).await;
        if let (Ok(row), Some(mgr)) = (&res, &self.manager) {
            if through_tunnel && !row.ok {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                if mgr.status().state != ConnectionState::Connected {
                    res = Err(AppError::new(ErrorCode::TestAbortedDisconnected));
                }
            }
        }

        match &res {
            Ok(row) => {
                let _ = TestResultRepo::new(&self.store).insert(row);
                let _ = AuditRepo::new(&self.store, self.clock.as_ref()).append(&NewAuditEntry {
                    event: AuditEvent::TestRun,
                    profile_id: None,
                    session_id: row.session_id.clone(),
                    outcome: if row.ok {
                        AuditOutcome::Ok
                    } else {
                        AuditOutcome::Error
                    },
                    error_code: row.error_code.clone(),
                    detail: Some("speed".to_string()),
                });
            }
            Err(err) => {
                if matches!(
                    err.code,
                    ErrorCode::TestAbortedDisconnected | ErrorCode::TestTimeout
                ) {
                    let now = self.clock.now_ms();
                    let row = TestResult {
                        id: self.id_gen.next_id(),
                        session_id: session_id.clone(),
                        kind: TestKind::Speed,
                        started_at: now,
                        finished_at: now,
                        through_tunnel,
                        ok: false,
                        error_code: Some(err.code.as_str().to_string()),
                        ping_median_ms: None,
                        ping_min_ms: None,
                        ping_max_ms: None,
                        ping_loss_percent: None,
                        download_mbps: None,
                        upload_mbps: None,
                        bytes_transferred: None,
                    };
                    let _ = TestResultRepo::new(&self.store).insert(&row);
                }
                let _ = AuditRepo::new(&self.store, self.clock.as_ref()).append(&NewAuditEntry {
                    event: AuditEvent::TestRun,
                    profile_id: None,
                    session_id,
                    outcome: AuditOutcome::Error,
                    error_code: Some(err.code.as_str().to_string()),
                    detail: Some("speed".to_string()),
                });
            }
        }

        res
    }

    pub fn spawn_auto_ping_listener(
        self: &Arc<Self>,
        manager: &ConnectionManager,
    ) -> tokio::task::JoinHandle<()> {
        let runner = Arc::clone(self);
        let mut rx = manager.subscribe();
        let store = Arc::clone(&self.store);
        let clock = Arc::clone(&self.clock);

        tokio::spawn(async move {
            let mut last_session: Option<String> = None;
            loop {
                if rx.changed().await.is_err() {
                    break;
                }
                let st = rx.borrow().clone();
                if st.state == ConnectionState::Connected {
                    if st.session_id != last_session {
                        last_session = st.session_id.clone();
                        let enabled = SettingsRepo::new(&store, clock.as_ref())
                            .get("auto_ping_after_connect")
                            .map(|v| v == "true")
                            .unwrap_or(false);
                        if enabled {
                            let r = Arc::clone(&runner);
                            tokio::spawn(async move {
                                let _ = r.run_ping(true).await;
                            });
                        }
                    }
                } else if matches!(
                    st.state,
                    ConnectionState::Disconnected | ConnectionState::Failed
                ) {
                    last_session = None;
                }
            }
        })
    }
}
