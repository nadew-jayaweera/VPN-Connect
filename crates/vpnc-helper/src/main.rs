#[cfg(debug_assertions)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::{Parser, Subcommand};
use vpnc_core::helper_proto::{
    DEFAULT_ALLOWED_USERS_PATH, DEFAULT_HELPER_CONFIG_PATH, DEFAULT_SOCKET_PATH,
};
use vpnc_core::paths::current_uid;
use vpnc_core::redact::redact;
use vpnc_helper::installer::{add_user, install, remove_user, uninstall, InstallOptions};
use vpnc_helper::{
    HelperDaemonConfig, HelperServer, DEFAULT_SESSION_DIR_NAME, DEFAULT_STATE_FILE_NAME,
};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

#[derive(Parser, Debug)]
#[command(name = "vpnconnecthelper", version = vpnc_core::VERSION)]
struct Cli {
    #[command(subcommand)]
    command: Option<HelperCommand>,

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

#[derive(Subcommand, Debug)]
enum HelperCommand {
    Install {
        #[arg(long)]
        user_uid: u32,
        #[arg(long)]
        engine_path: std::path::PathBuf,
        #[arg(long, default_value = "/")]
        root: std::path::PathBuf,
    },
    Uninstall {
        #[arg(long, default_value = "/")]
        root: std::path::PathBuf,
    },
    AddUser {
        uid: u32,
        #[arg(long, default_value = "/")]
        root: std::path::PathBuf,
    },
    RemoveUser {
        uid: u32,
        #[arg(long, default_value = "/")]
        root: std::path::PathBuf,
    },
}

fn build_config(cli: &Cli) -> HelperDaemonConfig {
    #[cfg_attr(not(debug_assertions), allow(unused_mut))]
    let mut cfg = HelperDaemonConfig::production();
    #[cfg(debug_assertions)]
    {
        if cli.dev {
            cfg.require_root_engine_owner = false;
        }
        if let Some(ref sock) = cli.socket {
            if let Some(parent) = sock.parent() {
                cfg.state_path = parent.join(DEFAULT_STATE_FILE_NAME);
                cfg.session_dir = parent.join(DEFAULT_SESSION_DIR_NAME);
            }
            cfg.socket_path = sock.clone();
        }
        if let Some(ref users) = cli.allowed_users {
            cfg.allowed_users_path = users.clone();
        }
        if let Some(ref conf) = cli.config {
            cfg.config_path = conf.clone();
        }
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = cli;
    }
    let _ = (
        DEFAULT_SOCKET_PATH,
        DEFAULT_ALLOWED_USERS_PATH,
        DEFAULT_HELPER_CONFIG_PATH,
        DEFAULT_STATE_FILE_NAME,
        DEFAULT_SESSION_DIR_NAME,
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
    let caller_uid = current_uid();

    if let Some(cmd) = cli.command {
        let res = match cmd {
            HelperCommand::Install {
                user_uid,
                engine_path,
                root,
            } => install(&InstallOptions {
                user_uid,
                engine_path,
                root,
                caller_uid,
                require_root_engine_owner: true,
            }),
            HelperCommand::Uninstall { root } => uninstall(&root, caller_uid).await,
            HelperCommand::AddUser { uid, root } => add_user(uid, &root, caller_uid),
            HelperCommand::RemoveUser { uid, root } => remove_user(uid, &root, caller_uid),
        };
        if let Err(e) = res {
            eprintln!(
                "vpnconnecthelper error: {} ({})",
                e.code.as_str(),
                redact(&e.to_string())
            );
            std::process::exit(1);
        }
        return;
    }

    #[cfg(unix)]
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
    }

    let cfg = build_config(&cli);

    let server = match HelperServer::bind_and_init(cfg).await {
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

    let shutdown = async {
        while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };

    if let Err(e) = server.run(shutdown).await {
        eprintln!(
            "vpnconnecthelper error: {} ({})",
            e.code.as_str(),
            redact(&e.to_string())
        );
        std::process::exit(1);
    }
}
