use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command as StdCommand;
use std::time::{Duration, Instant};

use vpnc_core::engine::config::{build, write_config, BuildOptions, DEFAULT_TUN_NAME};
use vpnc_core::engine::runner::{
    read_proc_start_time, EngineRunner, PidFile, RunnerOptions, PID_FILE_NAME,
};
use vpnc_core::error::ErrorCode;
use vpnc_core::profile::{ProfileSpec, Protocol, Security, Transport};
use vpnc_core::redact::{build_redacting_subscriber, register_secret, RotatingFileWriter};
use vpnc_core::ConnectionMode;

fn fake_engine_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fake-engine"))
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn sample_spec() -> ProfileSpec {
    ProfileSpec {
        name: "Runner Test".into(),
        protocol: Protocol::Trojan,
        host: "tj.example.com".into(),
        port: 443,
        user_id: None,
        password: Some("runner-test-pw".into()),
        ss_method: None,
        vmess_security: None,
        flow: None,
        transport: Transport::Tcp,
        transport_host: None,
        transport_path: None,
        grpc_service_name: None,
        security: Security::Tls,
        sni: Some("tj.example.com".into()),
        alpn: None,
        fingerprint: None,
        allow_insecure: false,
        reality_public_key: None,
        reality_short_id: None,
    }
}

fn make_opts(dir: &std::path::Path, probe_port: u16, mode: &str) -> RunnerOptions {
    let cfg = build(
        &sample_spec(),
        &BuildOptions {
            mode: ConnectionMode::Proxy,
            proxy_port: free_port(),
            probe_port,
            probe_username: "u".into(),
            probe_password: "p".into(),
            tun_name: DEFAULT_TUN_NAME.into(),
        },
    )
    .unwrap();
    let cfg_path = write_config(dir, &cfg).unwrap();
    let mut opts = RunnerOptions::new(fake_engine_bin(), cfg_path, dir.to_path_buf(), probe_port);
    opts.env_overrides
        .push(("FAKE_ENGINE_MODE".into(), mode.into()));
    opts
}

fn proc_alive(pid: u32) -> bool {
    let stat_path = format!("/proc/{pid}/stat");
    if let Ok(stat) = fs::read_to_string(&stat_path) {
        // Ignore zombies ('Z')
        if let Some((_, after)) = stat.rsplit_once(')') {
            if after.trim_start().starts_with('Z') {
                return false;
            }
        }
        return true;
    }
    false
}

#[tokio::test]
async fn ok_mode_ready_under_2s_and_removes_config_on_stop() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = make_opts(tmp.path(), free_port(), "ok");
    let cfg_path = opts.config_path.clone();

    let t0 = Instant::now();
    let mut proc = EngineRunner::start(opts).await.unwrap();
    assert!(t0.elapsed() < Duration::from_secs(2));
    assert!(cfg_path.exists());

    let pid = proc.pid();
    proc.stop().await.unwrap();
    assert!(!cfg_path.exists());
    assert!(!proc_alive(pid));
}

#[tokio::test]
async fn never_ready_times_out_and_kills_process() {
    let tmp = tempfile::tempdir().unwrap();
    let mut opts = make_opts(tmp.path(), free_port(), "never_ready");
    opts.readiness_timeout = Duration::from_secs(1);

    let err = EngineRunner::start(opts).await.err().unwrap();
    assert_eq!(err.code, ErrorCode::EngineStartTimeout);
}

#[tokio::test]
async fn exit_on_start_gives_engine_start_failed_with_log_tail() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = make_opts(tmp.path(), free_port(), "exit_on_start");

    let err = EngineRunner::start(opts).await.err().unwrap();
    assert_eq!(err.code, ErrorCode::EngineStartFailed);
    let tail = err.params.get("log_tail").expect("log_tail param");
    assert!(tail.contains("simulated startup error"), "tail={tail}");
}

#[tokio::test]
async fn crash_after_resolves_wait_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = make_opts(tmp.path(), free_port(), "crash_after:0.2");

    let mut proc = EngineRunner::start(opts).await.unwrap();
    let code = tokio::time::timeout(Duration::from_secs(3), proc.wait_exit())
        .await
        .expect("wait_exit should resolve");
    assert_eq!(code, Some(2));
    proc.stop().await.unwrap();
}

#[tokio::test]
async fn ignore_sigterm_escalates_to_sigkill() {
    let tmp = tempfile::tempdir().unwrap();
    let mut opts = make_opts(tmp.path(), free_port(), "ignore_sigterm");
    opts.stop_grace = Duration::from_millis(300);

    let mut proc = EngineRunner::start(opts).await.unwrap();
    let pid = proc.pid();
    proc.stop().await.unwrap();
    assert!(!proc_alive(pid));
}

#[tokio::test]
async fn dropping_engine_process_kills_group() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = make_opts(tmp.path(), free_port(), "ok");
    let pid = {
        let proc = EngineRunner::start(opts).await.unwrap();
        let pid = proc.pid();
        assert!(proc_alive(pid));
        pid
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!proc_alive(pid));
}

#[tokio::test]
async fn orphan_cleanup_kills_matching_and_refuses_mismatched_start_time() {
    let tmp = tempfile::tempdir().unwrap();
    let port = free_port();
    let opts = make_opts(tmp.path(), port, "ok");
    let proc = EngineRunner::start(opts).await.unwrap();
    let pid = proc.pid();
    let pid_path = tmp.path().join(PID_FILE_NAME);
    let saved_pidfile = fs::read_to_string(&pid_path).unwrap();

    // Forget proc without running Drop so it stays an orphan.
    std::mem::forget(proc);
    assert!(proc_alive(pid));

    // 1. Mismatched start_time_ticks -> must NOT kill
    let mut bad: PidFile = serde_json::from_str(&saved_pidfile).unwrap();
    bad.start_time_ticks = bad.start_time_ticks.saturating_add(999);
    fs::write(&pid_path, serde_json::to_string(&bad).unwrap()).unwrap();
    EngineRunner::cleanup_orphan(tmp.path()).await.unwrap();
    assert!(proc_alive(pid), "mismatched start time must not be killed");

    // 2. Matching pidfile -> MUST kill orphan
    fs::write(&pid_path, &saved_pidfile).unwrap();
    EngineRunner::cleanup_orphan(tmp.path()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!proc_alive(pid), "matching orphan should be killed");

    // 3. Unrelated process with mismatched start time
    let mut sleeper = StdCommand::new("sleep").arg("5").spawn().unwrap();
    let sleep_pid = sleeper.id();
    let fake_pf = PidFile {
        pid: sleep_pid,
        start_time_ticks: read_proc_start_time(sleep_pid).unwrap_or(1) + 50,
        engine_path: fake_engine_bin().display().to_string(),
    };
    fs::write(&pid_path, serde_json::to_string(&fake_pf).unwrap()).unwrap();
    EngineRunner::cleanup_orphan(tmp.path()).await.unwrap();
    assert!(proc_alive(sleep_pid));
    let _ = sleeper.kill();
    let _ = sleeper.wait();
}

#[tokio::test]
async fn write_secret_to_log_is_redacted() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let secret = "engine-canary-secret-token-7788";
    register_secret(secret);

    let subscriber = build_redacting_subscriber(&state_dir).unwrap();
    let _guard = tracing::subscriber::set_default(subscriber);

    let mut opts = make_opts(tmp.path(), free_port(), "write_secret_to_log");
    opts.env_overrides
        .push(("FAKE_ENGINE_SECRET".into(), secret.into()));

    let mut proc = EngineRunner::start(opts).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    proc.stop().await.unwrap();

    let log_content = fs::read_to_string(RotatingFileWriter::log_path(&state_dir)).unwrap();
    assert!(
        !log_content.contains(secret),
        "secret leaked: {log_content}"
    );
}
