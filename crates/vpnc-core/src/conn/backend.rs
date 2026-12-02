use std::future::Future;
use std::net::TcpListener;
use std::path::PathBuf;
use std::pin::Pin;

use std::sync::Arc;
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::engine::config::{
    build, write_config, BuildOptions, CONFIG_FILE_NAME, DEFAULT_TUN_NAME,
};
use crate::engine::runner::{EngineProcess, EngineRunner, RunnerOptions, PID_FILE_NAME};
use crate::env::{validate_with, EnvContext, Role};
use crate::error::{AppError, ErrorCode};
use crate::helper_proto::{
    read_frame, write_frame, HelperClient, HelperEvent, HelperRequest, HelperResponse,
    HelperTunnelState, HelperWireRequest, PROTOCOL_VERSION,
};
use crate::paths::current_uid;
use crate::profile::ProfileSpec;
use crate::state::ConnectionMode;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone)]
pub struct StartedTunnel {
    pub probe_port: u16,
    pub probe_username: String,
    pub probe_password: String,
    pub exit_rx: watch::Receiver<Option<Option<i32>>>,
}

pub trait TunnelBackend: Send + Sync {
    fn mode(&self) -> ConnectionMode;
    fn preflight(&self) -> BoxFuture<'_, Result<(), AppError>>;
    fn start(&self, spec: ProfileSpec) -> BoxFuture<'_, Result<StartedTunnel, AppError>>;
    fn stop(&self) -> BoxFuture<'_, Result<(), AppError>>;
    fn verify_clean(&self) -> BoxFuture<'_, Result<(), AppError>>;
    fn repair(&self) -> BoxFuture<'_, Result<(), AppError>>;
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyOutcome {
    pub exit_ip: Option<String>,
    pub exit_ip_unchanged: bool,
}

pub trait Verifier: Send + Sync {
    fn verify<'a>(
        &'a self,
        probe_port: u16,
        username: &'a str,
        password: &'a str,
    ) -> BoxFuture<'a, Result<VerifyOutcome, AppError>>;

    fn probe_once<'a>(
        &'a self,
        probe_port: u16,
        username: &'a str,
        password: &'a str,
    ) -> BoxFuture<'a, Result<(), AppError>> {
        Box::pin(async move {
            self.verify(probe_port, username, password).await?;
            Ok(())
        })
    }
}

pub struct HelperBackend {
    client: HelperClient,
    engine_path: Option<PathBuf>,
    data_dir: PathBuf,
    sub_task: Mutex<Option<JoinHandle<()>>>,
}

impl HelperBackend {
    pub fn new(client: HelperClient, engine_path: Option<PathBuf>, data_dir: PathBuf) -> Self {
        Self {
            client,
            engine_path,
            data_dir,
            sub_task: Mutex::new(None),
        }
    }

    pub fn client(&self) -> &HelperClient {
        &self.client
    }
}

impl TunnelBackend for HelperBackend {
    fn mode(&self) -> ConnectionMode {
        ConnectionMode::Tun
    }

    fn preflight(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            let ctx = EnvContext {
                is_linux: cfg!(target_os = "linux"),
                uid: current_uid(),
                engine_path_env: self.engine_path.clone(),
                path_env: std::env::var_os("PATH"),
                data_dir: self.data_dir.clone(),
                system_engine_path: self
                    .engine_path
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(crate::env::SYSTEM_ENGINE_PATH)),
                helper_socket_path: Some(self.client.socket_path().to_path_buf()),
            };
            tokio::task::spawn_blocking(move || validate_with(Role::Client, &ctx))
                .await
                .map_err(|e| {
                    AppError::new(ErrorCode::Internal)
                        .with_param("reason", "preflight task failed")
                        .with_source(e)
                })??;
            Ok(())
        })
    }

    fn start(&self, spec: ProfileSpec) -> BoxFuture<'_, Result<StartedTunnel, AppError>> {
        Box::pin(async move {
            let probe_port = allocate_loopback_port()?;
            let probe_username = Uuid::new_v4().to_string();
            let probe_password = Uuid::new_v4().to_string();
            let session_id = Uuid::new_v4().to_string();

            let (exit_tx, exit_rx) = watch::channel(None);
            let sub_handle = spawn_helper_subscribe(&self.client, exit_tx).await?;

            let res = self
                .client
                .request(&HelperRequest::Connect {
                    spec: Box::new(spec),
                    probe_port,
                    probe_username: probe_username.clone(),
                    probe_password: probe_password.clone(),
                    session_id,
                    tun_name: None,
                })
                .await;

            match res {
                Ok(HelperResponse::Connected {
                    probe_port: actual_port,
                    ..
                }) => {
                    let mut guard = self.sub_task.lock().await;
                    if let Some(prev) = guard.take() {
                        prev.abort();
                    }
                    *guard = Some(sub_handle);
                    Ok(StartedTunnel {
                        probe_port: actual_port,
                        probe_username,
                        probe_password,
                        exit_rx,
                    })
                }
                Ok(_) => {
                    sub_handle.abort();
                    Err(AppError::new(ErrorCode::Internal)
                        .with_param("reason", "unexpected helper connect response"))
                }
                Err(e) => {
                    sub_handle.abort();
                    Err(e)
                }
            }
        })
    }

    fn stop(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            if let Some(h) = self.sub_task.lock().await.take() {
                h.abort();
            }
            self.client.request(&HelperRequest::Disconnect).await?;
            Ok(())
        })
    }

    fn verify_clean(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            match self.client.status().await? {
                HelperResponse::Status {
                    state: HelperTunnelState::Idle,
                    ..
                } => Ok(()),
                HelperResponse::Status {
                    state: HelperTunnelState::Failed,
                    ..
                } => Err(AppError::new(ErrorCode::TeardownIncomplete)),
                _ => Ok(()),
            }
        })
    }

    fn repair(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            if let Some(h) = self.sub_task.lock().await.take() {
                h.abort();
            }
            self.client.request(&HelperRequest::Repair).await?;
            Ok(())
        })
    }
}

pub fn backend_for_mode(
    mode: ConnectionMode,
    engine_path: PathBuf,
    runtime_dir: PathBuf,
    data_dir: PathBuf,
    proxy_port: u16,
    helper_client: HelperClient,
) -> Arc<dyn TunnelBackend> {
    match mode {
        ConnectionMode::Proxy => Arc::new(LocalProxyBackend::new(
            engine_path,
            runtime_dir,
            data_dir,
            proxy_port,
        )),
        ConnectionMode::Tun => Arc::new(HelperBackend::new(
            helper_client,
            Some(engine_path),
            data_dir,
        )),
    }
}

async fn spawn_helper_subscribe(
    client: &HelperClient,
    exit_tx: watch::Sender<Option<Option<i32>>>,
) -> Result<JoinHandle<()>, AppError> {
    #[cfg(not(unix))]
    {
        let _ = (client, exit_tx);
        Err(AppError::new(ErrorCode::EnvUnsupported)
            .with_param("reason", "unix sockets require unix"))
    }
    #[cfg(unix)]
    {
        let sock = client.socket_path();
        if !sock.exists() {
            return Err(AppError::new(ErrorCode::HelperNotInstalled));
        }
        let mut stream = tokio::net::UnixStream::connect(sock).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                AppError::new(ErrorCode::HelperNotInstalled).with_source(e)
            } else {
                AppError::new(ErrorCode::HelperUnreachable)
                    .with_param("reason", "helper subscribe connect failed")
                    .with_source(e)
            }
        })?;

        let wire = HelperWireRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: Uuid::new_v4().to_string(),
            request: HelperRequest::Subscribe,
        };
        let bytes = serde_json::to_vec(&wire)?;
        write_frame(&mut stream, &bytes).await?;
        let ack_bytes = read_frame(&mut stream).await?;
        let ack: HelperResponse = serde_json::from_slice(&ack_bytes).map_err(|e| {
            AppError::new(ErrorCode::HelperUnreachable)
                .with_param("reason", "invalid subscribe ack")
                .with_source(e)
        })?;
        if let HelperResponse::Error {
            code,
            params,
            retryable,
        } = ack
        {
            let mut err = AppError::new(code);
            for (k, v) in params {
                err = err.with_param(k, v);
            }
            if retryable {
                err = err.with_retryable(true);
            }
            return Err(err);
        }

        let handle = tokio::spawn(async move {
            while let Ok(ev_bytes) = read_frame(&mut stream).await {
                if let Ok(ev) = serde_json::from_slice::<HelperEvent>(&ev_bytes) {
                    match ev {
                        HelperEvent::EngineExited { exit_code } => {
                            let _ = exit_tx.send(Some(exit_code));
                            break;
                        }
                        HelperEvent::StateChanged {
                            state: HelperTunnelState::Failed,
                            ..
                        } => {
                            let _ = exit_tx.send(Some(None));
                            break;
                        }
                        _ => {}
                    }
                }
            }
        });
        Ok(handle)
    }
}

pub struct LocalProxyBackend {
    engine_path: PathBuf,
    runtime_dir: PathBuf,
    data_dir: PathBuf,
    proxy_port: u16,
    active: Mutex<Option<EngineProcess>>,
}

impl LocalProxyBackend {
    pub fn new(
        engine_path: PathBuf,
        runtime_dir: PathBuf,
        data_dir: PathBuf,
        proxy_port: u16,
    ) -> Self {
        Self {
            engine_path,
            runtime_dir,
            data_dir,
            proxy_port,
            active: Mutex::new(None),
        }
    }
}

impl TunnelBackend for LocalProxyBackend {
    fn mode(&self) -> ConnectionMode {
        ConnectionMode::Proxy
    }

    fn preflight(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            let ctx = EnvContext {
                is_linux: cfg!(target_os = "linux"),
                uid: current_uid(),
                engine_path_env: Some(self.engine_path.clone()),
                path_env: std::env::var_os("PATH"),
                data_dir: self.data_dir.clone(),
                system_engine_path: self.engine_path.clone(),
                helper_socket_path: None,
            };
            tokio::task::spawn_blocking(move || validate_with(Role::Client, &ctx))
                .await
                .map_err(|e| {
                    AppError::new(ErrorCode::Internal)
                        .with_param("reason", "preflight task failed")
                        .with_source(e)
                })??;
            Ok(())
        })
    }

    fn start(&self, spec: ProfileSpec) -> BoxFuture<'_, Result<StartedTunnel, AppError>> {
        Box::pin(async move {
            let probe_port = allocate_loopback_port()?;
            let probe_username = Uuid::new_v4().to_string();
            let probe_password = Uuid::new_v4().to_string();

            let cfg = build(
                &spec,
                &BuildOptions {
                    mode: ConnectionMode::Proxy,
                    proxy_port: self.proxy_port,
                    probe_port,
                    probe_username: probe_username.clone(),
                    probe_password: probe_password.clone(),
                    tun_name: DEFAULT_TUN_NAME.to_string(),
                },
            )?;
            let config_path = write_config(&self.runtime_dir, &cfg)?;
            let opts = RunnerOptions::new(
                self.engine_path.clone(),
                config_path,
                self.runtime_dir.clone(),
                probe_port,
            );
            let proc = EngineRunner::start(opts).await?;
            let exit_rx = proc.exit_receiver();
            let mut active = self.active.lock().await;
            *active = Some(proc);
            Ok(StartedTunnel {
                probe_port,
                probe_username,
                probe_password,
                exit_rx,
            })
        })
    }

    fn stop(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            let mut active = self.active.lock().await;
            if let Some(mut proc) = active.take() {
                proc.stop().await?;
            }
            Ok(())
        })
    }

    fn verify_clean(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            let pid_exists = self.runtime_dir.join(PID_FILE_NAME).exists();
            let cfg_exists = self.runtime_dir.join(CONFIG_FILE_NAME).exists();
            if pid_exists || cfg_exists {
                return Err(AppError::new(ErrorCode::TeardownIncomplete));
            }
            Ok(())
        })
    }

    fn repair(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            self.stop().await?;
            EngineRunner::cleanup_orphan(&self.runtime_dir).await?;
            let _ = std::fs::remove_file(self.runtime_dir.join(CONFIG_FILE_NAME));
            self.verify_clean().await
        })
    }
}

fn allocate_loopback_port() -> Result<u16, AppError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}
