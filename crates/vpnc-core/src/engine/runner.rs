use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Instant};

use crate::engine::config::remove_config;
use crate::error::{AppError, ErrorCode};
use crate::paths::ensure_dir_0700;
use crate::redact::redact;

pub const DEFAULT_READINESS_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_STOP_GRACE: Duration = Duration::from_secs(5);
pub const PID_FILE_NAME: &str = "engine.pid";
const LOG_TAIL_CAP: usize = 20;

#[derive(Debug, Clone)]
pub struct RunnerOptions {
    pub engine_path: PathBuf,
    pub config_path: PathBuf,
    pub runtime_dir: PathBuf,
    pub probe_port: u16,
    pub readiness_timeout: Duration,
    pub stop_grace: Duration,
    pub env_overrides: Vec<(String, String)>,
    pub tun_name: Option<String>,
}

impl RunnerOptions {
    pub fn new(
        engine_path: PathBuf,
        config_path: PathBuf,
        runtime_dir: PathBuf,
        probe_port: u16,
    ) -> Self {
        Self {
            engine_path,
            config_path,
            runtime_dir,
            probe_port,
            readiness_timeout: DEFAULT_READINESS_TIMEOUT,
            stop_grace: DEFAULT_STOP_GRACE,
            env_overrides: Vec::new(),
            tun_name: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PidFile {
    pub pid: u32,
    pub start_time_ticks: u64,
    pub engine_path: String,
}

pub struct EngineRunner;

pub struct EngineProcess {
    pid: u32,
    pid_path: PathBuf,
    config_path: PathBuf,
    stop_grace: Duration,
    exit_rx: watch::Receiver<Option<Option<i32>>>,
    waiter_task: Option<JoinHandle<()>>,
    _io_tasks: Vec<JoinHandle<()>>,
    stopped: bool,
}

impl EngineProcess {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn exit_receiver(&self) -> watch::Receiver<Option<Option<i32>>> {
        self.exit_rx.clone()
    }

    pub async fn wait_exit(&self) -> Option<i32> {
        let mut rx = self.exit_rx.clone();
        loop {
            if let Some(code) = *rx.borrow() {
                return code;
            }
            if rx.changed().await.is_err() {
                return None;
            }
        }
    }

    pub async fn stop(&mut self) -> Result<(), AppError> {
        if self.stopped {
            return Ok(());
        }
        self.stopped = true;

        if self.exit_rx.borrow().is_none() {
            send_group_sigterm(self.pid);
            let exited = timeout(self.stop_grace, self.wait_exit()).await.is_ok();
            if !exited {
                send_group_sigkill(self.pid);
                let _ = timeout(self.stop_grace, self.wait_exit()).await;
            }
        }

        if let Some(handle) = self.waiter_task.take() {
            let _ = handle.await;
        }
        let _ = fs::remove_file(&self.pid_path);
        remove_config(&self.config_path)?;
        Ok(())
    }
}

impl Drop for EngineProcess {
    fn drop(&mut self) {
        if !self.stopped {
            self.stopped = true;
            send_group_sigkill(self.pid);
            let _ = fs::remove_file(&self.pid_path);
            let _ = remove_config(&self.config_path);
        }
    }
}

impl EngineRunner {
    pub async fn start(opts: RunnerOptions) -> Result<EngineProcess, AppError> {
        ensure_dir_0700(&opts.runtime_dir)?;

        let mut cmd = Command::new(&opts.engine_path);
        cmd.arg("run")
            .arg("-c")
            .arg(&opts.config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        for (k, v) in &opts.env_overrides {
            cmd.env(k, v);
        }

        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn().map_err(|err| {
            AppError::new(ErrorCode::EngineStartFailed)
                .with_param("reason", "failed to spawn engine")
                .with_source(err)
        })?;

        let pid = child
            .id()
            .ok_or_else(|| AppError::new(ErrorCode::EngineStartFailed))?;

        let pid_path = opts.runtime_dir.join(PID_FILE_NAME);
        write_pidfile(&pid_path, pid, &opts.engine_path)?;

        let tail = Arc::new(Mutex::new(VecDeque::with_capacity(LOG_TAIL_CAP)));
        let mut io_tasks = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            io_tasks.push(spawn_log_reader(stdout, Arc::clone(&tail)));
        }
        if let Some(stderr) = child.stderr.take() {
            io_tasks.push(spawn_log_reader(stderr, Arc::clone(&tail)));
        }

        let (exit_tx, exit_rx) = watch::channel(None);
        let waiter_task = tokio::spawn(async move {
            let status: Option<ExitStatus> = child.wait().await.ok();
            let code = status.and_then(|s| s.code());
            let _ = exit_tx.send(Some(code));
        });

        let ready = wait_until_ready(
            opts.probe_port,
            opts.tun_name.as_deref(),
            opts.readiness_timeout,
            exit_rx.clone(),
        )
        .await;

        match ready {
            Ok(()) => Ok(EngineProcess {
                pid,
                pid_path,
                config_path: opts.config_path,
                stop_grace: opts.stop_grace,
                exit_rx,
                waiter_task: Some(waiter_task),
                _io_tasks: io_tasks,
                stopped: false,
            }),
            Err(err) => {
                send_group_sigkill(pid);
                let _ = timeout(opts.stop_grace, waiter_task).await;
                for t in io_tasks {
                    let _ = timeout(Duration::from_millis(200), t).await;
                }
                let _ = fs::remove_file(&pid_path);
                let _ = remove_config(&opts.config_path);

                if err.code == ErrorCode::EngineStartFailed {
                    let tail_str = collect_tail(&tail);
                    return Err(err.with_param("log_tail", tail_str));
                }
                Err(err)
            }
        }
    }

    pub async fn cleanup_orphan(runtime_dir: &Path) -> Result<(), AppError> {
        let pid_path = runtime_dir.join(PID_FILE_NAME);
        if !pid_path.exists() {
            return Ok(());
        }

        let raw = match fs::read_to_string(&pid_path) {
            Ok(s) => s,
            Err(_) => {
                let _ = fs::remove_file(&pid_path);
                return Ok(());
            }
        };

        let Ok(pidfile) = serde_json::from_str::<PidFile>(&raw) else {
            let _ = fs::remove_file(&pid_path);
            return Ok(());
        };

        if matches_live_process(&pidfile) {
            send_group_sigterm(pidfile.pid);
            let deadline = Instant::now() + DEFAULT_STOP_GRACE;
            while Instant::now() < deadline && proc_exists(pidfile.pid) {
                sleep(Duration::from_millis(50)).await;
            }
            if proc_exists(pidfile.pid) {
                send_group_sigkill(pidfile.pid);
                let kill_deadline = Instant::now() + DEFAULT_STOP_GRACE;
                while Instant::now() < kill_deadline && proc_exists(pidfile.pid) {
                    sleep(Duration::from_millis(50)).await;
                }
            }
        }

        let _ = fs::remove_file(&pid_path);
        Ok(())
    }
}

async fn wait_until_ready(
    probe_port: u16,
    tun_name: Option<&str>,
    readiness_timeout: Duration,
    mut exit_rx: watch::Receiver<Option<Option<i32>>>,
) -> Result<(), AppError> {
    let deadline = Instant::now() + readiness_timeout;
    loop {
        if exit_rx.borrow().is_some() {
            return Err(AppError::new(ErrorCode::EngineStartFailed));
        }

        let tun_ok = tun_name.map(interface_exists).unwrap_or(true);
        if tun_ok && TcpStream::connect(("127.0.0.1", probe_port)).await.is_ok() {
            return Ok(());
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(AppError::new(ErrorCode::EngineStartTimeout));
        }

        let step = Duration::from_millis(30).min(deadline - now);
        tokio::select! {
            _ = sleep(step) => {}
            changed = exit_rx.changed() => {
                if changed.is_ok() && exit_rx.borrow().is_some() {
                    return Err(AppError::new(ErrorCode::EngineStartFailed));
                }
            }
        }
    }
}

fn spawn_log_reader<R>(reader: R, tail: Arc<Mutex<VecDeque<String>>>) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let clean = redact(&line);
            tracing::debug!(target: "engine", "{clean}");
            if let Ok(mut guard) = tail.lock() {
                if guard.len() >= LOG_TAIL_CAP {
                    guard.pop_front();
                }
                guard.push_back(clean);
            }
        }
    })
}

fn collect_tail(tail: &Arc<Mutex<VecDeque<String>>>) -> String {
    tail.lock()
        .map(|g| g.iter().cloned().collect::<Vec<_>>().join("\n"))
        .unwrap_or_default()
}

fn write_pidfile(pid_path: &Path, pid: u32, engine_path: &Path) -> Result<(), AppError> {
    let start_time_ticks = read_proc_start_time(pid).unwrap_or(0);
    let resolved_exe = fs::canonicalize(engine_path).unwrap_or_else(|_| engine_path.to_path_buf());
    let pidfile = PidFile {
        pid,
        start_time_ticks,
        engine_path: resolved_exe.display().to_string(),
    };
    let json = serde_json::to_string(&pidfile)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(pid_path)?;
        f.write_all(json.as_bytes())?;
        f.flush()?;
        fs::set_permissions(pid_path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(pid_path)?;
        f.write_all(json.as_bytes())?;
        f.flush()?;
    }
    Ok(())
}

pub fn read_proc_start_time(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = stat.rsplit_once(')')?.1;
    // Field 3 (state) is index 0 after ')', so field 22 (starttime) is index 19.
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

pub fn proc_exists(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

fn interface_exists(name: &str) -> bool {
    #[cfg(unix)]
    {
        let Ok(cstr) = std::ffi::CString::new(name) else {
            return false;
        };
        // SAFETY: cstr is a valid NUL-terminated string.
        unsafe { libc::if_nametoindex(cstr.as_ptr()) != 0 }
    }
    #[cfg(not(unix))]
    {
        Path::new("/sys/class/net").join(name).exists()
    }
}

pub fn matches_live_process(pidfile: &PidFile) -> bool {
    let Some(actual_start) = read_proc_start_time(pidfile.pid) else {
        return false;
    };
    if actual_start == 0 || actual_start != pidfile.start_time_ticks {
        return false;
    }
    let Ok(actual_exe) = fs::read_link(format!("/proc/{}/exe", pidfile.pid)) else {
        return false;
    };
    let actual_canon = fs::canonicalize(&actual_exe).unwrap_or(actual_exe);
    let expected_canon = fs::canonicalize(&pidfile.engine_path)
        .unwrap_or_else(|_| PathBuf::from(&pidfile.engine_path));
    actual_canon == expected_canon
}

pub fn send_group_sigterm(pid: u32) {
    #[cfg(unix)]
    unsafe {
        libc::kill(-(pid as i32), libc::SIGTERM);
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

pub fn send_group_sigkill(pid: u32) {
    #[cfg(unix)]
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}
