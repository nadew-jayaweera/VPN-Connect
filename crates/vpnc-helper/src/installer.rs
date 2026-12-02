use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use vpnc_core::error::{AppError, ErrorCode};
use vpnc_core::helper_proto::{HelperClient, HelperRequest};

use crate::{load_allowed_users, validate_engine_path};

pub const SYSTEMD_SERVICE_REL: &str = "etc/systemd/system/vpnconnect-helper.service";
pub const HELPER_TOML_REL: &str = "etc/vpnconnect/helper.toml";
pub const ALLOWED_USERS_REL: &str = "etc/vpnconnect/allowed_users";
pub const ETC_DIR_REL: &str = "etc/vpnconnect";

pub const SYSTEMD_UNIT_CONTENT: &str = "\
[Unit]
Description=VPN Connect Privileged Helper
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/vpnconnecthelper
Restart=on-failure
RestartSec=2
RuntimeDirectory=vpnconnect
RuntimeDirectoryMode=0755
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/run/vpnconnect
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW

[Install]
WantedBy=multi-user.target
";

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub user_uid: u32,
    pub engine_path: PathBuf,
    pub root: PathBuf,
    pub caller_uid: u32,
    pub require_root_engine_owner: bool,
}

pub fn render_helper_toml(engine_path: &Path) -> String {
    format!("engine_path = \"{}\"\n", engine_path.display())
}

pub fn render_allowed_users(uids: &BTreeSet<u32>) -> String {
    let mut out = String::new();
    for uid in uids {
        out.push_str(&format!("{uid}\n"));
    }
    out
}

pub fn install(opts: &InstallOptions) -> Result<(), AppError> {
    if opts.caller_uid != 0 {
        return Err(AppError::new(ErrorCode::PrivilegeRequired));
    }

    validate_engine_path(&opts.engine_path, opts.require_root_engine_owner)?;

    let toml_path = opts.root.join(HELPER_TOML_REL);
    let users_path = opts.root.join(ALLOWED_USERS_REL);
    let unit_path = opts.root.join(SYSTEMD_SERVICE_REL);

    let mut uids: BTreeSet<u32> = load_allowed_users(&users_path)?.into_iter().collect();
    uids.insert(opts.user_uid);

    write_if_changed(&toml_path, &render_helper_toml(&opts.engine_path), 0o644)?;
    write_if_changed(&users_path, &render_allowed_users(&uids), 0o644)?;
    write_if_changed(&unit_path, SYSTEMD_UNIT_CONTENT, 0o644)?;

    if opts.root == Path::new("/") {
        let _ = Command::new("systemctl").arg("daemon-reload").status();
        let status = Command::new("systemctl")
            .args(["enable", "--now", "vpnconnect-helper.service"])
            .status()
            .map_err(|e| {
                AppError::new(ErrorCode::Internal)
                    .with_param("reason", "failed to invoke systemctl")
                    .with_source(e)
            })?;
        if !status.success() {
            return Err(AppError::new(ErrorCode::Internal)
                .with_param("reason", "systemctl enable --now failed"));
        }
    }

    Ok(())
}

pub async fn uninstall(root: &Path, caller_uid: u32) -> Result<(), AppError> {
    if caller_uid != 0 {
        return Err(AppError::new(ErrorCode::PrivilegeRequired));
    }

    if root == Path::new("/") {
        let client = HelperClient::default_system();
        let _ = client.request(&HelperRequest::Disconnect).await;
        let _ = Command::new("systemctl")
            .args(["disable", "--now", "vpnconnect-helper.service"])
            .status();
        let _ = Command::new("systemctl").arg("daemon-reload").status();
    }

    for rel in [HELPER_TOML_REL, ALLOWED_USERS_REL, SYSTEMD_SERVICE_REL] {
        let p = root.join(rel);
        match fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }

    let etc_dir = root.join(ETC_DIR_REL);
    if etc_dir.exists() {
        let _ = fs::remove_dir(&etc_dir);
    }

    Ok(())
}

pub fn add_user(uid: u32, root: &Path, caller_uid: u32) -> Result<(), AppError> {
    if caller_uid != 0 {
        return Err(AppError::new(ErrorCode::PrivilegeRequired));
    }
    let users_path = root.join(ALLOWED_USERS_REL);
    let mut uids: BTreeSet<u32> = load_allowed_users(&users_path)?.into_iter().collect();
    uids.insert(uid);
    write_if_changed(&users_path, &render_allowed_users(&uids), 0o644)
}

pub fn remove_user(uid: u32, root: &Path, caller_uid: u32) -> Result<(), AppError> {
    if caller_uid != 0 {
        return Err(AppError::new(ErrorCode::PrivilegeRequired));
    }
    let users_path = root.join(ALLOWED_USERS_REL);
    let mut uids: BTreeSet<u32> = load_allowed_users(&users_path)?.into_iter().collect();
    uids.remove(&uid);
    write_if_changed(&users_path, &render_allowed_users(&uids), 0o644)
}

fn write_if_changed(path: &Path, content: &str, mode: u32) -> Result<(), AppError> {
    if let Ok(existing) = fs::read_to_string(path) {
        if existing == content {
            return Ok(());
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    Ok(())
}
