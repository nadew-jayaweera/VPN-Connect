#[cfg(debug_assertions)]
use std::path::PathBuf;

use clap::Parser;
use vpnc_core::helper_proto::{
    DEFAULT_ALLOWED_USERS_PATH, DEFAULT_HELPER_CONFIG_PATH, DEFAULT_SOCKET_PATH,
};
use vpnc_core::redact::redact;
use vpnc_helper::{HelperDaemonConfig, HelperServer};

#[derive(Parser, Debug)]
#[command(name = "vpnconnecthelper", version = vpnc_core::VERSION)]
struct Cli {
    /// Enable development mode (debug builds only) allowing path overrides and non-root engine ownership.
    #[cfg(debug_assertions)]
    #[arg(long)]
    dev: bool,

    #[cfg(debug_assertions)]
    #[arg(long)]
    socket: Option<PathBuf>,

    #[cfg(debug_assertions)]
    #[arg(long)]
    allowed_users: Option<PathBuf>,

    #[cfg(debug_assertions)]
    #[arg(long)]
    config: Option<PathBuf>,
}

fn build_config(cli: Cli) -> HelperDaemonConfig {
    #[cfg_attr(not(debug_assertions), allow(unused_mut))]
    let mut cfg = HelperDaemonConfig::production();
    #[cfg(debug_assertions)]
    {
        if cli.dev {
            cfg.require_root_engine_owner = false;
        }
        if let Some(sock) = cli.socket {
            cfg.socket_path = sock;
        }
        if let Some(users) = cli.allowed_users {
            cfg.allowed_users_path = users;
        }
        if let Some(conf) = cli.config {
            cfg.config_path = conf;
        }
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = cli;
        let _ = (
            DEFAULT_SOCKET_PATH,
            DEFAULT_ALLOWED_USERS_PATH,
            DEFAULT_HELPER_CONFIG_PATH,
        );
    }
    let _ = (
        DEFAULT_SOCKET_PATH,
        DEFAULT_ALLOWED_USERS_PATH,
        DEFAULT_HELPER_CONFIG_PATH,
    );
    cfg
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();

    let cli = Cli::parse();
    let cfg = build_config(cli);

    let server = match HelperServer::bind_and_init(cfg) {
        Ok(s) => s,
        Err(e) => {
            let msg = redact(&e.to_string());
            eprintln!(
                "vpnconnecthelper startup failed: {} ({})",
                e.code.as_str(),
                msg
            );
            std::process::exit(1);
        }
    };

    let shutdown = std::future::pending::<()>();

    if let Err(e) = server.run(shutdown).await {
        eprintln!(
            "vpnconnecthelper error: {} ({})",
            e.code.as_str(),
            redact(&e.to_string())
        );
        std::process::exit(1);
    }
}
