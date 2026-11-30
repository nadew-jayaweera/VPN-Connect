use std::future::Future;
use std::net::TcpListener;
use std::path::PathBuf;
use std::pin::Pin;

use tokio::sync::{watch, Mutex};
use uuid::Uuid;

use crate::engine::config::{
    build, write_config, BuildOptions, CONFIG_FILE_NAME, DEFAULT_TUN_NAME,
};
use crate::engine::runner::{EngineProcess, EngineRunner, RunnerOptions, PID_FILE_NAME};
use crate::env::{validate_with, EnvContext, Role};
use crate::error::{AppError, ErrorCode};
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
}

#[derive(Debug, Default)]
pub struct TodoVerifier;

impl Verifier for TodoVerifier {
    fn verify<'a>(
        &'a self,
        _probe_port: u16,
        _username: &'a str,
        _password: &'a str,
    ) -> BoxFuture<'a, Result<VerifyOutcome, AppError>> {
        Box::pin(async {
            Err(AppError::new(ErrorCode::Internal)
                .with_param("reason", "verification not implemented"))
        })
    }
}

// TODO(Prompt 16): implement HelperBackend for TUN mode.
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
            };
            validate_with(Role::Client, &ctx)?;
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
