use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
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

    let probe = cfg["inbounds"]
        .as_array()
        .and_then(|arr| arr.iter().find(|i| i["tag"] == "probe"))
        .unwrap_or_else(|| {
            eprintln!("probe inbound not found");
            process::exit(2);
        });

    let probe_port = probe["listen_port"]
        .as_u64()
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or_else(|| {
            eprintln!("probe inbound listen_port not found");
            process::exit(2);
        });

    let expected_user = probe["users"]
        .as_array()
        .and_then(|u| u.first())
        .and_then(|u| u["username"].as_str())
        .unwrap_or("")
        .to_string();
    let expected_pass = probe["users"]
        .as_array()
        .and_then(|u| u.first())
        .and_then(|u| u["password"].as_str())
        .unwrap_or("")
        .to_string();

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

    for stream in listener.incoming().flatten() {
        let user = expected_user.clone();
        let pass = expected_pass.clone();
        thread::spawn(move || {
            let _ = handle_socks5(stream, &user, &pass);
        });
    }
}

fn handle_socks5(
    mut client: TcpStream,
    expected_user: &str,
    expected_pass: &str,
) -> std::io::Result<()> {
    // 1. Greeting: VER, NMETHODS, METHODS...
    let mut head = [0u8; 2];
    client.read_exact(&mut head)?;
    if head[0] != 0x05 {
        return Ok(());
    }
    let nmethods = head[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods)?;

    if !methods.contains(&0x02) {
        // Require username/password auth (0x02).
        client.write_all(&[0x05, 0xFF])?;
        return Ok(());
    }
    client.write_all(&[0x05, 0x02])?;

    // 2. RFC 1929 Username/Password Auth
    let mut auth_head = [0u8; 2];
    client.read_exact(&mut auth_head)?;
    if auth_head[0] != 0x01 {
        return Ok(());
    }
    let ulen = auth_head[1] as usize;
    let mut ubuf = vec![0u8; ulen];
    client.read_exact(&mut ubuf)?;
    let mut plen_buf = [0u8; 1];
    client.read_exact(&mut plen_buf)?;
    let plen = plen_buf[0] as usize;
    let mut pbuf = vec![0u8; plen];
    client.read_exact(&mut pbuf)?;

    if ubuf != expected_user.as_bytes() || pbuf != expected_pass.as_bytes() {
        client.write_all(&[0x01, 0x01])?;
        return Ok(());
    }
    client.write_all(&[0x01, 0x00])?;

    // 3. Request: VER CMD RSV ATYP ...
    let mut req = [0u8; 4];
    client.read_exact(&mut req)?;
    if req[0] != 0x05 || req[1] != 0x01 {
        client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
        return Ok(());
    }

    let target_addr: SocketAddr = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip)?;
            let mut port_b = [0u8; 2];
            client.read_exact(&mut port_b)?;
            SocketAddr::from((Ipv4Addr::from(ip), u16::from_be_bytes(port_b)))
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            client.read_exact(&mut dlen)?;
            let mut host_b = vec![0u8; dlen[0] as usize];
            client.read_exact(&mut host_b)?;
            let mut port_b = [0u8; 2];
            client.read_exact(&mut port_b)?;
            let host = String::from_utf8_lossy(&host_b);
            let port = u16::from_be_bytes(port_b);
            let ip: std::net::IpAddr = host
                .parse()
                .unwrap_or(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
            SocketAddr::new(ip, port)
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip)?;
            let mut port_b = [0u8; 2];
            client.read_exact(&mut port_b)?;
            SocketAddr::from((Ipv6Addr::from(ip), u16::from_be_bytes(port_b)))
        }
        _ => {
            client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
            return Ok(());
        }
    };

    // Only forward to loopback targets in fake-engine.
    if !target_addr.ip().is_loopback() {
        client.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
        return Ok(());
    }

    let upstream = match TcpStream::connect(target_addr) {
        Ok(s) => s,
        Err(_) => {
            client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
            return Ok(());
        }
    };

    client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])?;

    let mut c_read = client.try_clone()?;
    let mut u_write = upstream.try_clone()?;
    let t1 = thread::spawn(move || {
        let _ = std::io::copy(&mut c_read, &mut u_write);
    });
    let mut u_read = upstream;
    let mut c_write = client;
    let _ = std::io::copy(&mut u_read, &mut c_write);
    let _ = t1.join();
    Ok(())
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
