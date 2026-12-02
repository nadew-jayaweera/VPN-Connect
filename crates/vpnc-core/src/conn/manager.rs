use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot, watch};

use crate::audit::{AuditEvent, AuditOutcome, AuditRepo, NewAuditEntry};
use crate::clock::{Clock, IdGen, SystemClock, UuidGen};
use crate::conn::backend::{TunnelBackend, Verifier};
use crate::conn::state::{try_transition, Trigger};
use crate::engine::runner::EngineRunner;
use crate::error::{AppError, ErrorCode};
use crate::helper_proto::{HelperClient, HelperResponse, HelperTunnelState};
use crate::profile::{dedupe_key, ProfileRepo, ProfileSpec};
use crate::session::{EndReason, SessionRepo};
use crate::settings::SettingsRepo;
use crate::state::{ConnectionMode, ConnectionState};
use crate::store::Store;

pub const REPLAY_WINDOW: Duration = Duration::from_secs(60);
pub const DEFAULT_STOP_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_WATCHDOG_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionStatus {
    pub state: ConnectionState,
    pub profile_id: Option<String>,
    pub mode: ConnectionMode,
    pub session_id: Option<String>,
    pub since: i64,
    pub last_error: Option<ErrorCode>,
    pub reconnect_required: bool,
    pub exit_ip: Option<String>,
    pub exit_ip_unchanged: bool,
}

#[derive(Debug, Clone)]
pub struct ManagerOptions {
    pub stop_timeout: Duration,
    pub replay_window: Duration,
    pub watchdog_interval: Duration,
}

impl Default for ManagerOptions {
    fn default() -> Self {
        Self {
            stop_timeout: DEFAULT_STOP_TIMEOUT,
            replay_window: REPLAY_WINDOW,
            watchdog_interval: DEFAULT_WATCHDOG_INTERVAL,
        }
    }
}

enum Command {
    Connect {
        profile_id: String,
        request_id: String,
        reply: oneshot::Sender<Result<ConnectionStatus, AppError>>,
    },
    Disconnect {
        request_id: String,
        reply: oneshot::Sender<Result<ConnectionStatus, AppError>>,
    },
    Repair {
        reply: oneshot::Sender<Result<ConnectionStatus, AppError>>,
    },
    Attach {
        client: HelperClient,
        owner_uid: u32,
        reply: oneshot::Sender<Result<bool, AppError>>,
    },
    ProfileUpdated {
        profile_id: String,
    },
    Shutdown {
        reply: oneshot::Sender<Result<(), AppError>>,
    },
}

#[derive(Clone)]
pub struct ConnectionManager {
    tx: mpsc::Sender<Command>,
    status_rx: watch::Receiver<ConnectionStatus>,
    probe_rx: watch::Receiver<Option<(u16, String, String)>>,
}

impl ConnectionManager {
    pub fn spawn(
        store: Arc<Store>,
        backend: Arc<dyn TunnelBackend>,
        verifier: Arc<dyn Verifier>,
        clock: Arc<dyn Clock>,
        id_gen: Arc<dyn IdGen>,
        opts: ManagerOptions,
    ) -> Self {
        let initial = ConnectionStatus {
            state: ConnectionState::Disconnected,
            profile_id: None,
            mode: backend.mode(),
            session_id: None,
            since: clock.now_ms(),
            last_error: None,
            reconnect_required: false,
            exit_ip: None,
            exit_ip_unchanged: false,
        };
        let (status_tx, status_rx) = watch::channel(initial.clone());
        let (probe_tx, probe_rx) = watch::channel(None);
        let (tx, rx) = mpsc::channel(32);

        let actor = Actor {
            store,
            backend,
            verifier,
            clock,
            id_gen,
            opts,
            status: initial,
            status_tx,
            probe_tx,
            rx,
            replay: HashMap::new(),
            exit_rx: None,
            active_probe: None,
            watchdog_failures: 0,
        };
        tokio::spawn(actor.run());

        Self {
            tx,
            status_rx,
            probe_rx,
        }
    }

    pub async fn connect(
        &self,
        profile_id: impl Into<String>,
        request_id: impl Into<String>,
    ) -> Result<ConnectionStatus, AppError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(Command::Connect {
                profile_id: profile_id.into(),
                request_id: request_id.into(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| AppError::new(ErrorCode::Internal))?;
        reply_rx
            .await
            .map_err(|_| AppError::new(ErrorCode::Internal))?
    }

    pub async fn disconnect(
        &self,
        request_id: impl Into<String>,
    ) -> Result<ConnectionStatus, AppError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(Command::Disconnect {
                request_id: request_id.into(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| AppError::new(ErrorCode::Internal))?;
        reply_rx
            .await
            .map_err(|_| AppError::new(ErrorCode::Internal))?
    }

    pub async fn repair(&self) -> Result<ConnectionStatus, AppError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(Command::Repair { reply: reply_tx })
            .await
            .map_err(|_| AppError::new(ErrorCode::Internal))?;
        reply_rx
            .await
            .map_err(|_| AppError::new(ErrorCode::Internal))?
    }

    pub async fn attach(&self, client: &HelperClient, owner_uid: u32) -> Result<bool, AppError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(Command::Attach {
                client: client.clone(),
                owner_uid,
                reply: reply_tx,
            })
            .await
            .map_err(|_| AppError::new(ErrorCode::Internal))?;
        reply_rx
            .await
            .map_err(|_| AppError::new(ErrorCode::Internal))?
    }

    pub fn status(&self) -> ConnectionStatus {
        self.status_rx.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<ConnectionStatus> {
        self.status_rx.clone()
    }

    pub fn probe_credentials(&self) -> Option<(u16, String, String)> {
        self.probe_rx.borrow().clone()
    }

    pub async fn notify_profile_updated(&self, profile_id: impl Into<String>) {
        let _ = self
            .tx
            .send(Command::ProfileUpdated {
                profile_id: profile_id.into(),
            })
            .await;
    }

    pub async fn shutdown(&self) -> Result<(), AppError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(Command::Shutdown { reply: reply_tx })
            .await
            .is_err()
        {
            return Ok(());
        }
        reply_rx
            .await
            .map_err(|_| AppError::new(ErrorCode::Internal))?
    }

    pub async fn recover(
        runtime_dir: &Path,
        store: &Store,
        clock: &dyn Clock,
    ) -> Result<(), AppError> {
        EngineRunner::cleanup_orphan(runtime_dir).await?;
        let id_gen = UuidGen;
        let sessions = SessionRepo::new(store, clock, &id_gen);
        sessions.close_open_sessions(EndReason::AppExit)?;
        Ok(())
    }
}

#[derive(Clone)]
enum CachedOutcome {
    Ok(ConnectionStatus),
    Err(ErrorCode, BTreeMap<String, String>),
}

impl CachedOutcome {
    fn from_result(res: &Result<ConnectionStatus, AppError>) -> Self {
        match res {
            Ok(st) => CachedOutcome::Ok(st.clone()),
            Err(err) => CachedOutcome::Err(err.code, err.params.clone()),
        }
    }

    fn into_result(self) -> Result<ConnectionStatus, AppError> {
        match self {
            CachedOutcome::Ok(st) => Ok(st),
            CachedOutcome::Err(code, params) => {
                let mut err = AppError::new(code);
                err.params = params;
                Err(err)
            }
        }
    }
}

struct Actor {
    store: Arc<Store>,
    backend: Arc<dyn TunnelBackend>,
    verifier: Arc<dyn Verifier>,
    clock: Arc<dyn Clock>,
    id_gen: Arc<dyn IdGen>,
    opts: ManagerOptions,
    status: ConnectionStatus,
    status_tx: watch::Sender<ConnectionStatus>,
    probe_tx: watch::Sender<Option<(u16, String, String)>>,
    rx: mpsc::Receiver<Command>,
    replay: HashMap<String, (Instant, CachedOutcome)>,
    exit_rx: Option<watch::Receiver<Option<Option<i32>>>>,
    active_probe: Option<(u16, String, String)>,
    watchdog_failures: u32,
}

impl Actor {
    async fn run(mut self) {
        loop {
            if let Some(mut exit_rx) = self.exit_rx.clone() {
                let watchdog_enabled =
                    self.status.state == ConnectionState::Connected && self.active_probe.is_some();
                let wd_interval = self.opts.watchdog_interval;
                tokio::select! {
                    cmd = self.rx.recv() => {
                        let Some(cmd) = cmd else { break };
                        if self.handle_command(cmd).await {
                            break;
                        }
                    }
                    changed = exit_rx.changed() => {
                        if changed.is_ok() && exit_rx.borrow().is_some() {
                            self.handle_engine_crash().await;
                        } else if changed.is_err() {
                            self.exit_rx = None;
                        }
                    }
                    _ = tokio::time::sleep(wd_interval), if watchdog_enabled => {
                        if self.run_watchdog_tick().await {
                            break;
                        }
                    }
                }
            } else {
                let Some(cmd) = self.rx.recv().await else {
                    break;
                };
                if self.handle_command(cmd).await {
                    break;
                }
            }
        }
    }

    async fn handle_command(&mut self, cmd: Command) -> bool {
        match cmd {
            Command::Connect {
                profile_id,
                request_id,
                reply,
            } => {
                let res = if let Some(cached) = self.check_replay(&request_id) {
                    cached
                } else {
                    let r = self.do_connect(&profile_id).await;
                    self.store_replay(request_id, &r);
                    r
                };
                let _ = reply.send(res);
                false
            }
            Command::Disconnect { request_id, reply } => {
                let res = if let Some(cached) = self.check_replay(&request_id) {
                    cached
                } else {
                    let r = self.do_disconnect(EndReason::User).await;
                    self.store_replay(request_id, &r);
                    r
                };
                let _ = reply.send(res);
                false
            }
            Command::Repair { reply } => {
                let res = self.do_repair().await;
                let _ = reply.send(res);
                false
            }
            Command::Attach {
                client,
                owner_uid,
                reply,
            } => {
                let res = self.do_attach(client, owner_uid).await;
                let _ = reply.send(res);
                false
            }
            Command::ProfileUpdated { profile_id } => {
                if self.status.profile_id.as_deref() == Some(profile_id.as_str())
                    && !matches!(
                        self.status.state,
                        ConnectionState::Disconnected | ConnectionState::Failed
                    )
                {
                    self.status.reconnect_required = true;
                    self.publish_status();
                }
                false
            }
            Command::Shutdown { reply } => {
                let res = match self.status.state {
                    ConnectionState::Disconnected | ConnectionState::Failed => Ok(()),
                    _ => self.do_disconnect(EndReason::AppExit).await.map(|_| ()),
                };
                let _ = reply.send(res);
                true
            }
        }
    }

    fn audit_append(
        &self,
        event: AuditEvent,
        profile_id: Option<&str>,
        session_id: Option<&str>,
        outcome: AuditOutcome,
        error_code: Option<&str>,
    ) {
        let audit = AuditRepo::new(&self.store, self.clock.as_ref());
        let _ = audit.append(&NewAuditEntry {
            event,
            profile_id: profile_id.map(ToOwned::to_owned),
            session_id: session_id.map(ToOwned::to_owned),
            outcome,
            error_code: error_code.map(ToOwned::to_owned),
            detail: None,
        });
    }

    fn close_session(&self, session_id: &str, reason: EndReason, error_code: Option<&str>) {
        let repo = SessionRepo::new(&self.store, self.clock.as_ref(), self.id_gen.as_ref());
        let _ = repo.close(session_id, reason, error_code);
    }

    fn check_replay(&mut self, request_id: &str) -> Option<Result<ConnectionStatus, AppError>> {
        let now = Instant::now();
        let window = self.opts.replay_window;
        self.replay
            .retain(|_, (ts, _)| now.duration_since(*ts) <= window);
        self.replay
            .get(request_id)
            .map(|(_, outcome)| outcome.clone().into_result())
    }

    fn store_replay(&mut self, request_id: String, res: &Result<ConnectionStatus, AppError>) {
        self.replay.insert(
            request_id,
            (Instant::now(), CachedOutcome::from_result(res)),
        );
    }

    fn publish_status(&self) {
        let _ = self.probe_tx.send(self.active_probe.clone());
        let _ = self.status_tx.send(self.status.clone());
    }

    fn transition(&mut self, to: ConnectionState, trigger: Trigger) -> Result<(), AppError> {
        let next = try_transition(self.status.state, to, trigger)?;
        self.status.state = next;
        self.status.since = self.clock.now_ms();
        self.publish_status();
        Ok(())
    }

    async fn do_connect(&mut self, profile_id: &str) -> Result<ConnectionStatus, AppError> {
        match self.status.state {
            ConnectionState::Connected => {
                if self.status.profile_id.as_deref() == Some(profile_id) {
                    return Ok(self.status.clone());
                }
                return self.do_switch(profile_id).await;
            }
            ConnectionState::Connecting
            | ConnectionState::Verifying
            | ConnectionState::Disconnecting
            | ConnectionState::Switching => {
                return Err(AppError::new(ErrorCode::Busy));
            }
            ConnectionState::Disconnected | ConnectionState::Failed => {}
        }

        let profile = ProfileRepo::new(&self.store, self.clock.as_ref(), self.id_gen.as_ref())
            .get(profile_id)?;
        let spec_hash = dedupe_key(&profile.spec);
        let session = SessionRepo::new(&self.store, self.clock.as_ref(), self.id_gen.as_ref())
            .open(profile_id, self.backend.mode(), Some(&spec_hash))?;

        self.status.profile_id = Some(profile_id.to_string());
        self.status.session_id = Some(session.id.clone());
        self.status.last_error = None;
        self.status.reconnect_required = false;
        self.status.exit_ip = None;
        self.status.exit_ip_unchanged = false;
        self.transition(ConnectionState::Connecting, Trigger::UserConnect)?;

        self.audit_append(
            AuditEvent::ConnectRequested,
            Some(profile_id),
            Some(&session.id),
            AuditOutcome::Ok,
            None,
        );

        if let Err(err) = self.backend.preflight().await {
            return self
                .fail_connect(profile_id, &session.id, EndReason::ConnectFailed, err)
                .await;
        }

        let started = match self.run_cancellable_start(profile.spec).await {
            StartOrCancel::Started(res) => match res {
                Ok(st) => st,
                Err(err) => {
                    let _ = self.stop_and_verify().await;
                    return self
                        .fail_connect(profile_id, &session.id, EndReason::ConnectFailed, err)
                        .await;
                }
            },
            StartOrCancel::Cancelled(cancel_reply, reason) => {
                let res = self
                    .cancel_during_connect(profile_id, &session.id, reason)
                    .await;
                if let Some(tx) = cancel_reply {
                    let _ = tx.send(res);
                }
                return Err(AppError::new(ErrorCode::Busy));
            }
        };

        self.exit_rx = Some(started.exit_rx.clone());
        self.transition(ConnectionState::Verifying, Trigger::EngineReady)?;

        let verify_outcome = match self
            .run_cancellable_verify(
                started.probe_port,
                &started.probe_username,
                &started.probe_password,
            )
            .await
        {
            VerifyOrCancel::Verified(res) => match res {
                Ok(outcome) => outcome,
                Err(err) => {
                    let _ = self.stop_and_verify().await;
                    self.exit_rx = None;
                    return self
                        .fail_connect(profile_id, &session.id, EndReason::VerifyFailed, err)
                        .await;
                }
            },
            VerifyOrCancel::Crashed => {
                let _ = self.stop_and_verify().await;
                self.exit_rx = None;
                return self
                    .fail_connect(
                        profile_id,
                        &session.id,
                        EndReason::EngineCrash,
                        AppError::new(ErrorCode::EngineCrashed),
                    )
                    .await;
            }
            VerifyOrCancel::Cancelled(cancel_reply, reason) => {
                self.exit_rx = None;
                let res = self
                    .cancel_during_connect(profile_id, &session.id, reason)
                    .await;
                if let Some(tx) = cancel_reply {
                    let _ = tx.send(res);
                }
                return Err(AppError::new(ErrorCode::Busy));
            }
        };

        self.status.exit_ip = verify_outcome.exit_ip.clone();
        self.status.exit_ip_unchanged = verify_outcome.exit_ip_unchanged;
        self.active_probe = Some((
            started.probe_port,
            started.probe_username,
            started.probe_password,
        ));
        self.watchdog_failures = 0;
        self.transition(ConnectionState::Connected, Trigger::VerifyOk)?;

        let _ = SessionRepo::new(&self.store, self.clock.as_ref(), self.id_gen.as_ref())
            .mark_verified(&session.id, verify_outcome.exit_ip.as_deref());
        let _ = ProfileRepo::new(&self.store, self.clock.as_ref(), self.id_gen.as_ref())
            .touch_last_connected(profile_id);
        let _ =
            SettingsRepo::new(&self.store, self.clock.as_ref()).set("last_profile_id", profile_id);
        self.audit_append(
            AuditEvent::Connected,
            Some(profile_id),
            Some(&session.id),
            AuditOutcome::Ok,
            None,
        );

        Ok(self.status.clone())
    }

    async fn do_switch(&mut self, new_profile_id: &str) -> Result<ConnectionStatus, AppError> {
        let new_profile = ProfileRepo::new(&self.store, self.clock.as_ref(), self.id_gen.as_ref())
            .get(new_profile_id)?;
        let old_profile_id = self.status.profile_id.clone();
        let old_session_id = self.status.session_id.clone();
        let rollback_enabled = SettingsRepo::new(&self.store, self.clock.as_ref())
            .get("rollback_on_switch_failure")
            .map(|v| v == "true")
            .unwrap_or(true);

        self.exit_rx = None;
        self.active_probe = None;
        self.watchdog_failures = 0;
        self.transition(ConnectionState::Switching, Trigger::UserSwitch)?;

        self.audit_append(
            AuditEvent::SwitchStarted,
            Some(new_profile_id),
            old_session_id.as_deref(),
            AuditOutcome::Ok,
            None,
        );

        if let Err(err) = self.run_switching_stop().await {
            if let Some(ref old_sid) = old_session_id {
                self.close_session(old_sid, EndReason::Switch, Some(err.code.as_str()));
            }
            self.status.last_error = Some(err.code);
            let _ = self.transition(ConnectionState::Failed, Trigger::SwitchFailed);
            self.audit_append(
                AuditEvent::TeardownIncomplete,
                old_profile_id.as_deref(),
                old_session_id.as_deref(),
                AuditOutcome::Error,
                Some(err.code.as_str()),
            );
            return Err(err);
        }

        if let Some(ref old_sid) = old_session_id {
            self.close_session(old_sid, EndReason::Switch, None);
        }

        let new_hash = dedupe_key(&new_profile.spec);
        let new_session = SessionRepo::new(&self.store, self.clock.as_ref(), self.id_gen.as_ref())
            .open(new_profile_id, self.backend.mode(), Some(&new_hash))?;
        match self.start_and_verify_during_switch(new_profile.spec).await {
            Ok((outcome, started)) => {
                self.exit_rx = Some(started.exit_rx);
                self.active_probe = Some((
                    started.probe_port,
                    started.probe_username,
                    started.probe_password,
                ));
                self.watchdog_failures = 0;
                self.status.profile_id = Some(new_profile_id.to_string());
                self.status.session_id = Some(new_session.id.clone());
                self.status.last_error = None;
                self.status.reconnect_required = false;
                self.status.exit_ip = outcome.exit_ip.clone();
                self.status.exit_ip_unchanged = outcome.exit_ip_unchanged;
                self.transition(ConnectionState::Connected, Trigger::SwitchOk)?;

                let _ = SessionRepo::new(&self.store, self.clock.as_ref(), self.id_gen.as_ref())
                    .mark_verified(&new_session.id, outcome.exit_ip.as_deref());
                let _ = ProfileRepo::new(&self.store, self.clock.as_ref(), self.id_gen.as_ref())
                    .touch_last_connected(new_profile_id);
                let _ = SettingsRepo::new(&self.store, self.clock.as_ref())
                    .set("last_profile_id", new_profile_id);
                self.audit_append(
                    AuditEvent::Connected,
                    Some(new_profile_id),
                    Some(&new_session.id),
                    AuditOutcome::Ok,
                    None,
                );
                return Ok(self.status.clone());
            }
            Err((reason, err)) => {
                let _ = self.run_switching_stop().await;
                self.close_session(&new_session.id, reason, Some(err.code.as_str()));
            }
        }

        if rollback_enabled {
            if let Some(ref old_id) = old_profile_id {
                let old_profile_res =
                    ProfileRepo::new(&self.store, self.clock.as_ref(), self.id_gen.as_ref())
                        .get(old_id);
                if let Ok(old_profile) = old_profile_res {
                    let rb_hash = dedupe_key(&old_profile.spec);
                    let rb_session =
                        SessionRepo::new(&self.store, self.clock.as_ref(), self.id_gen.as_ref())
                            .open(old_id, self.backend.mode(), Some(&rb_hash))?;
                    match self.start_and_verify_during_switch(old_profile.spec).await {
                        Ok((outcome, started)) => {
                            self.exit_rx = Some(started.exit_rx);
                            self.active_probe = Some((
                                started.probe_port,
                                started.probe_username,
                                started.probe_password,
                            ));
                            self.watchdog_failures = 0;
                            self.status.profile_id = Some(old_id.clone());
                            self.status.session_id = Some(rb_session.id.clone());
                            self.status.last_error = Some(ErrorCode::SwitchFailedRolledBack);
                            self.status.reconnect_required = false;
                            self.status.exit_ip = outcome.exit_ip.clone();
                            self.status.exit_ip_unchanged = outcome.exit_ip_unchanged;
                            self.transition(ConnectionState::Connected, Trigger::SwitchOk)?;

                            let _ = SessionRepo::new(
                                &self.store,
                                self.clock.as_ref(),
                                self.id_gen.as_ref(),
                            )
                            .mark_verified(&rb_session.id, outcome.exit_ip.as_deref());
                            self.audit_append(
                                AuditEvent::SwitchRolledBack,
                                Some(old_id),
                                Some(&rb_session.id),
                                AuditOutcome::Ok,
                                Some(ErrorCode::SwitchFailedRolledBack.as_str()),
                            );
                            return Ok(self.status.clone());
                        }
                        Err((reason, err)) => {
                            let _ = self.run_switching_stop().await;
                            self.close_session(&rb_session.id, reason, Some(err.code.as_str()));
                        }
                    }
                }
            }
        }

        self.status.profile_id = None;
        self.status.session_id = None;
        self.status.last_error = Some(ErrorCode::SwitchFailed);
        self.status.reconnect_required = false;
        self.status.exit_ip = None;
        self.status.exit_ip_unchanged = false;
        self.transition(ConnectionState::Failed, Trigger::SwitchFailed)?;

        self.audit_append(
            AuditEvent::SwitchFailed,
            Some(new_profile_id),
            None,
            AuditOutcome::Error,
            Some(ErrorCode::SwitchFailed.as_str()),
        );

        Err(AppError::new(ErrorCode::SwitchFailed))
    }

    async fn run_switching_stop(&mut self) -> Result<(), AppError> {
        let backend = Arc::clone(&self.backend);
        let stop_timeout = self.opts.stop_timeout;
        let fut = stop_and_verify_with(backend, stop_timeout);
        tokio::pin!(fut);
        loop {
            tokio::select! {
                res = &mut fut => return res,
                cmd = self.rx.recv() => {
                    if let Some(cmd) = cmd {
                        self.reject_busy_during_switch(cmd);
                    }
                }
            }
        }
    }

    async fn start_and_verify_during_switch(
        &mut self,
        spec: ProfileSpec,
    ) -> Result<
        (
            crate::conn::backend::VerifyOutcome,
            crate::conn::backend::StartedTunnel,
        ),
        (EndReason, AppError),
    > {
        let backend = Arc::clone(&self.backend);
        let started = {
            let fut = backend.start(spec);
            tokio::pin!(fut);
            loop {
                tokio::select! {
                    res = &mut fut => break res.map_err(|e| (EndReason::ConnectFailed, e))?,
                    cmd = self.rx.recv() => {
                        if let Some(cmd) = cmd {
                            self.reject_busy_during_switch(cmd);
                        }
                    }
                }
            }
        };

        let mut exit_rx = started.exit_rx.clone();
        let verifier = Arc::clone(&self.verifier);
        let outcome = {
            let fut = verifier.verify(
                started.probe_port,
                &started.probe_username,
                &started.probe_password,
            );
            tokio::pin!(fut);
            loop {
                tokio::select! {
                    res = &mut fut => break res.map_err(|e| (EndReason::VerifyFailed, e))?,
                    changed = exit_rx.changed() => {
                        if changed.is_ok() && exit_rx.borrow().is_some() {
                            return Err((EndReason::EngineCrash, AppError::new(ErrorCode::EngineCrashed)));
                        }
                    }
                    cmd = self.rx.recv() => {
                        if let Some(cmd) = cmd {
                            self.reject_busy_during_switch(cmd);
                        }
                    }
                }
            }
        };

        Ok((outcome, started))
    }

    fn reject_busy_during_switch(&mut self, cmd: Command) {
        match cmd {
            Command::Connect {
                request_id, reply, ..
            }
            | Command::Disconnect { request_id, reply } => {
                let err = Err(AppError::new(ErrorCode::Busy));
                self.store_replay(request_id, &err);
                let _ = reply.send(err);
            }
            Command::Repair { reply } => {
                let _ = reply.send(Err(AppError::new(ErrorCode::Busy)));
            }
            Command::Attach { reply, .. } => {
                let _ = reply.send(Err(AppError::new(ErrorCode::Busy)));
            }
            Command::ProfileUpdated { .. } => {}
            Command::Shutdown { reply } => {
                let _ = reply.send(Err(AppError::new(ErrorCode::Busy)));
            }
        }
    }

    async fn run_cancellable_start(&mut self, spec: ProfileSpec) -> StartOrCancel {
        let backend = Arc::clone(&self.backend);
        let fut = backend.start(spec);
        tokio::pin!(fut);

        loop {
            tokio::select! {
                res = &mut fut => return StartOrCancel::Started(res),
                cmd = self.rx.recv() => {
                    match cmd {
                        Some(Command::Connect { request_id, reply, .. }) => {
                            let err = Err(AppError::new(ErrorCode::Busy));
                            self.store_replay(request_id, &err);
                            let _ = reply.send(err);
                        }
                        Some(Command::Disconnect { reply, .. }) => {
                            return StartOrCancel::Cancelled(Some(reply), EndReason::User);
                        }
                        Some(Command::Repair { reply }) => {
                            let _ = reply.send(Err(AppError::new(ErrorCode::Busy)));
                        }
                        Some(Command::Attach { reply, .. }) => {
                            let _ = reply.send(Err(AppError::new(ErrorCode::Busy)));
                        }
                        Some(Command::ProfileUpdated { profile_id }) => {
                            if self.status.profile_id.as_deref() == Some(profile_id.as_str()) {
                                self.status.reconnect_required = true;
                                self.publish_status();
                            }
                        }
                        Some(Command::Shutdown { reply }) => {
                            let _ = reply.send(Ok(()));
                            return StartOrCancel::Cancelled(None, EndReason::AppExit);
                        }
                        None => return StartOrCancel::Cancelled(None, EndReason::AppExit),
                    }
                }
            }
        }
    }

    async fn run_cancellable_verify(
        &mut self,
        probe_port: u16,
        username: &str,
        password: &str,
    ) -> VerifyOrCancel {
        let verifier = Arc::clone(&self.verifier);
        let fut = verifier.verify(probe_port, username, password);
        tokio::pin!(fut);
        let mut exit_rx = self.exit_rx.clone().expect("exit_rx set before verify");

        loop {
            tokio::select! {
                res = &mut fut => return VerifyOrCancel::Verified(res),
                changed = exit_rx.changed() => {
                    if changed.is_ok() && exit_rx.borrow().is_some() {
                        return VerifyOrCancel::Crashed;
                    }
                }
                cmd = self.rx.recv() => {
                    match cmd {
                        Some(Command::Connect { request_id, reply, .. }) => {
                            let err = Err(AppError::new(ErrorCode::Busy));
                            self.store_replay(request_id, &err);
                            let _ = reply.send(err);
                        }
                        Some(Command::Disconnect { reply, .. }) => {
                            return VerifyOrCancel::Cancelled(Some(reply), EndReason::User);
                        }
                        Some(Command::Repair { reply }) => {
                            let _ = reply.send(Err(AppError::new(ErrorCode::Busy)));
                        }
                        Some(Command::Attach { reply, .. }) => {
                            let _ = reply.send(Err(AppError::new(ErrorCode::Busy)));
                        }
                        Some(Command::ProfileUpdated { profile_id }) => {
                            if self.status.profile_id.as_deref() == Some(profile_id.as_str()) {
                                self.status.reconnect_required = true;
                                self.publish_status();
                            }
                        }
                        Some(Command::Shutdown { reply }) => {
                            let _ = reply.send(Ok(()));
                            return VerifyOrCancel::Cancelled(None, EndReason::AppExit);
                        }
                        None => return VerifyOrCancel::Cancelled(None, EndReason::AppExit),
                    }
                }
            }
        }
    }

    async fn fail_connect(
        &mut self,
        profile_id: &str,
        session_id: &str,
        reason: EndReason,
        err: AppError,
    ) -> Result<ConnectionStatus, AppError> {
        let trig = match self.status.state {
            ConnectionState::Connecting => Trigger::PreflightOrStartFailed,
            _ => Trigger::VerifyFailed,
        };
        self.status.last_error = Some(err.code);
        let _ = self.transition(ConnectionState::Failed, trig);

        self.close_session(session_id, reason, Some(err.code.as_str()));
        let event = if reason == EndReason::EngineCrash {
            AuditEvent::EngineCrashed
        } else {
            AuditEvent::ConnectFailed
        };
        self.audit_append(
            event,
            Some(profile_id),
            Some(session_id),
            AuditOutcome::Error,
            Some(err.code.as_str()),
        );

        Err(err)
    }

    async fn cancel_during_connect(
        &mut self,
        profile_id: &str,
        session_id: &str,
        reason: EndReason,
    ) -> Result<ConnectionStatus, AppError> {
        self.transition(ConnectionState::Disconnecting, Trigger::UserDisconnect)?;
        self.audit_append(
            AuditEvent::DisconnectRequested,
            Some(profile_id),
            Some(session_id),
            AuditOutcome::Ok,
            None,
        );

        self.finish_teardown(Some(profile_id), Some(session_id), reason)
            .await
    }

    async fn do_disconnect(&mut self, reason: EndReason) -> Result<ConnectionStatus, AppError> {
        match self.status.state {
            ConnectionState::Disconnected => return Ok(self.status.clone()),
            ConnectionState::Failed => {
                self.status.profile_id = None;
                self.status.session_id = None;
                self.status.last_error = None;
                self.status.reconnect_required = false;
                self.status.exit_ip = None;
                self.status.exit_ip_unchanged = false;
                self.transition(ConnectionState::Disconnected, Trigger::UserDismiss)?;
                return Ok(self.status.clone());
            }
            ConnectionState::Switching | ConnectionState::Disconnecting => {
                return Err(AppError::new(ErrorCode::Busy));
            }
            ConnectionState::Connected
            | ConnectionState::Connecting
            | ConnectionState::Verifying => {}
        }

        let profile_id = self.status.profile_id.clone();
        let session_id = self.status.session_id.clone();
        self.exit_rx = None;
        self.active_probe = None;
        self.watchdog_failures = 0;
        self.transition(ConnectionState::Disconnecting, Trigger::UserDisconnect)?;

        self.audit_append(
            AuditEvent::DisconnectRequested,
            profile_id.as_deref(),
            session_id.as_deref(),
            AuditOutcome::Ok,
            None,
        );

        self.finish_teardown(profile_id.as_deref(), session_id.as_deref(), reason)
            .await
    }

    async fn do_repair(&mut self) -> Result<ConnectionStatus, AppError> {
        if !matches!(
            self.status.state,
            ConnectionState::Failed | ConnectionState::Disconnected
        ) {
            return Err(AppError::new(ErrorCode::Busy));
        }

        match self.backend.repair().await {
            Ok(()) => {
                self.status.profile_id = None;
                self.status.session_id = None;
                self.status.last_error = None;
                self.status.reconnect_required = false;
                self.status.exit_ip = None;
                self.status.exit_ip_unchanged = false;
                if self.status.state == ConnectionState::Failed {
                    self.transition(ConnectionState::Disconnected, Trigger::RepairSucceeded)?;
                } else {
                    self.publish_status();
                }
                self.audit_append(AuditEvent::RepairRun, None, None, AuditOutcome::Ok, None);
                Ok(self.status.clone())
            }
            Err(_) => {
                let err = AppError::new(ErrorCode::TeardownIncomplete);
                self.audit_append(
                    AuditEvent::RepairRun,
                    None,
                    None,
                    AuditOutcome::Error,
                    Some(err.code.as_str()),
                );
                Err(err)
            }
        }
    }

    async fn do_attach(
        &mut self,
        client: HelperClient,
        expected_uid: u32,
    ) -> Result<bool, AppError> {
        if self.status.state != ConnectionState::Disconnected {
            return Ok(false);
        }

        let Ok(resp) = client.status().await else {
            return Ok(false);
        };

        let HelperResponse::Status {
            state: HelperTunnelState::Running,
            profile_id,
            session_id,
            owner_uid: Some(owner_uid),
            probe_port,
            since,
            ..
        } = resp
        else {
            return Ok(false);
        };

        if owner_uid != expected_uid {
            return Ok(false);
        }

        let port = probe_port.unwrap_or(0);
        if self.verifier.probe_once(port, "", "").await.is_err() {
            return Ok(false);
        }

        self.transition(ConnectionState::Connecting, Trigger::UserConnect)?;
        self.transition(ConnectionState::Verifying, Trigger::EngineReady)?;
        self.status.mode = ConnectionMode::Tun;
        self.status.profile_id = profile_id;
        self.status.session_id = session_id;
        self.status.since = since.unwrap_or_else(|| self.clock.now_ms());
        self.status.last_error = None;
        self.status.reconnect_required = false;
        self.watchdog_failures = 0;
        self.transition(ConnectionState::Connected, Trigger::VerifyOk)?;
        Ok(true)
    }

    async fn finish_teardown(
        &mut self,
        profile_id: Option<&str>,
        session_id: Option<&str>,
        reason: EndReason,
    ) -> Result<ConnectionStatus, AppError> {
        match self.stop_and_verify().await {
            Ok(()) => {
                if let Some(sid) = session_id {
                    self.close_session(sid, reason, None);
                }
                self.status.profile_id = None;
                self.status.session_id = None;
                self.status.last_error = None;
                self.status.reconnect_required = false;
                self.status.exit_ip = None;
                self.status.exit_ip_unchanged = false;
                self.transition(ConnectionState::Disconnected, Trigger::TeardownVerified)?;

                self.audit_append(
                    AuditEvent::Disconnected,
                    profile_id,
                    session_id,
                    AuditOutcome::Ok,
                    None,
                );
                Ok(self.status.clone())
            }
            Err(err) => {
                if let Some(sid) = session_id {
                    self.close_session(sid, reason, Some(err.code.as_str()));
                }
                self.status.last_error = Some(err.code);
                self.transition(ConnectionState::Failed, Trigger::TeardownIncomplete)?;

                self.audit_append(
                    AuditEvent::TeardownIncomplete,
                    profile_id,
                    session_id,
                    AuditOutcome::Error,
                    Some(err.code.as_str()),
                );
                Err(err)
            }
        }
    }

    async fn handle_engine_crash(&mut self) {
        self.exit_rx = None;
        self.active_probe = None;
        self.watchdog_failures = 0;
        if self.status.state != ConnectionState::Connected {
            return;
        }
        let profile_id = self.status.profile_id.clone();
        let session_id = self.status.session_id.clone();

        let teardown_res = self.stop_and_verify().await;
        let err_code = match teardown_res {
            Ok(()) => ErrorCode::EngineCrashed,
            Err(e) => e.code,
        };

        self.status.last_error = Some(err_code);
        let _ = self.transition(ConnectionState::Failed, Trigger::EngineCrashOrWatchdog);

        if let Some(ref sid) = session_id {
            self.close_session(sid, EndReason::EngineCrash, Some(err_code.as_str()));
        }
        self.audit_append(
            AuditEvent::EngineCrashed,
            profile_id.as_deref(),
            session_id.as_deref(),
            AuditOutcome::Error,
            Some(err_code.as_str()),
        );
    }

    async fn run_watchdog_tick(&mut self) -> bool {
        let Some((port, user, pass)) = self.active_probe.clone() else {
            return false;
        };
        let mut exit_rx = match self.exit_rx.clone() {
            Some(rx) => rx,
            None => return false,
        };
        let verifier = Arc::clone(&self.verifier);
        let fut = verifier.probe_once(port, &user, &pass);
        tokio::pin!(fut);

        loop {
            tokio::select! {
                res = &mut fut => {
                    match res {
                        Ok(()) => {
                            self.watchdog_failures = 0;
                        }
                        Err(_) => {
                            self.watchdog_failures += 1;
                            if self.watchdog_failures >= 3 {
                                self.handle_watchdog_failed().await;
                            }
                        }
                    }
                    return false;
                }
                changed = exit_rx.changed() => {
                    if changed.is_ok() && exit_rx.borrow().is_some() {
                        self.handle_engine_crash().await;
                        return false;
                    }
                }
                cmd = self.rx.recv() => {
                    let Some(cmd) = cmd else { return true };
                    if self.handle_command(cmd).await {
                        return true;
                    }
                    if self.status.state != ConnectionState::Connected {
                        return false;
                    }
                }
            }
        }
    }

    async fn handle_watchdog_failed(&mut self) {
        self.exit_rx = None;
        self.active_probe = None;
        self.watchdog_failures = 0;
        if self.status.state != ConnectionState::Connected {
            return;
        }
        let profile_id = self.status.profile_id.clone();
        let session_id = self.status.session_id.clone();

        let err_code = match self.stop_and_verify().await {
            Ok(()) => ErrorCode::ConnectVerifyFailed,
            Err(e) => e.code,
        };

        self.status.last_error = Some(err_code);
        let _ = self.transition(ConnectionState::Failed, Trigger::EngineCrashOrWatchdog);

        if let Some(ref sid) = session_id {
            self.close_session(sid, EndReason::VerifyFailed, Some(err_code.as_str()));
        }
        self.audit_append(
            AuditEvent::ConnectFailed,
            profile_id.as_deref(),
            session_id.as_deref(),
            AuditOutcome::Error,
            Some(err_code.as_str()),
        );
    }

    async fn stop_and_verify(&self) -> Result<(), AppError> {
        stop_and_verify_with(Arc::clone(&self.backend), self.opts.stop_timeout).await
    }
}

async fn stop_and_verify_with(
    backend: Arc<dyn TunnelBackend>,
    stop_timeout: Duration,
) -> Result<(), AppError> {
    let stop_res = tokio::time::timeout(stop_timeout, backend.stop()).await;
    match stop_res {
        Ok(Ok(())) => {}
        Ok(Err(_)) | Err(_) => return Err(AppError::new(ErrorCode::TeardownIncomplete)),
    }
    backend
        .verify_clean()
        .await
        .map_err(|_| AppError::new(ErrorCode::TeardownIncomplete))
}

enum StartOrCancel {
    Started(Result<crate::conn::backend::StartedTunnel, AppError>),
    Cancelled(
        Option<oneshot::Sender<Result<ConnectionStatus, AppError>>>,
        EndReason,
    ),
}

enum VerifyOrCancel {
    Verified(Result<crate::conn::backend::VerifyOutcome, AppError>),
    Crashed,
    Cancelled(
        Option<oneshot::Sender<Result<ConnectionStatus, AppError>>>,
        EndReason,
    ),
}

pub fn default_clock_and_id() -> (Arc<dyn Clock>, Arc<dyn IdGen>) {
    (Arc::new(SystemClock), Arc::new(UuidGen))
}
