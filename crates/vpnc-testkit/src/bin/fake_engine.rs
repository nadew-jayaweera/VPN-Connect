use std::env;
use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::process;
use std::thread;
use std::time::Duration;

use serde_json::Value;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "version") {
        println!("sing-box version 1.14.6");
        return;
    }

    let config_path = find_config_arg(&args).unwrap_or_else(|| {
        eprintln!("missing -c <config>");
        process::exit(2);
    });

    let raw = fs::read_to_string(&config_path).unwrap_or_else(|e| {
        eprintln!("failed to read config: {e}");
        process::exit(2);
    });
    let cfg: Value = serde_json::from_str(&raw).unwrap_or_else(|e| {
        eprintln!("invalid config json: {e}");
        process::exit(2);
    });

    let probe_port = cfg["inbounds"]
        .as_array()
        .and_then(|arr| arr.iter().find(|i| i["tag"] == "probe"))
        .and_then(|i| i["listen_port"].as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or_else(|| {
            eprintln!("probe inbound listen_port not found");
            process::exit(2);
        });

    let mode = env::var("FAKE_ENGINE_MODE").unwrap_or_else(|_| "ok".to_string());

    if mode == "exit_on_start" {
        println!("fake-engine initializing");
        eprintln!("fatal: simulated startup error");
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        process::exit(1);
    }

    if mode == "never_ready" {
        loop {
            thread::sleep(Duration::from_secs(60));
        }
    }

    if mode == "ignore_sigterm" {
        #[cfg(unix)]
        unsafe {
            libc::signal(libc::SIGTERM, libc::SIG_IGN);
        }
    }

    if let Some(secs_str) = mode.strip_prefix("slow_start:") {
        let secs: f64 = secs_str.parse().unwrap_or(1.0);
        thread::sleep(Duration::from_secs_f64(secs));
    }

    if mode == "write_secret_to_log" {
        let secret = env::var("FAKE_ENGINE_SECRET")
            .unwrap_or_else(|_| "fake-engine-canary-secret-42".to_string());
        println!("engine log with secret={secret}");
        eprintln!("engine stderr secret={secret}");
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
    }

    let listener = TcpListener::bind(("127.0.0.1", probe_port)).unwrap_or_else(|e| {
        eprintln!("failed to bind probe port {probe_port}: {e}");
        process::exit(3);
    });

    if let Some(secs_str) = mode.strip_prefix("crash_after:") {
        let secs: f64 = secs_str.parse().unwrap_or(0.2);
        thread::spawn(move || {
            thread::sleep(Duration::from_secs_f64(secs));
            eprintln!("fake-engine simulated crash");
            process::exit(2);
        });
    }

    for stream in listener.incoming() {
        drop(stream);
    }
}

fn find_config_arg(args: &[String]) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "-c" {
            return iter.next().cloned();
        }
    }
    None
}
