use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{AppError, ErrorCode};
use crate::paths::{current_uid, ensure_dir_0700, AppPaths};

pub const ENGINE_MIN_VERSION: &str = "1.14.6";
pub const ENGINE_MAX_TESTED: &str = "1.14.6";
pub const SYSTEM_ENGINE_PATH: &str = "/usr/lib/vpnconnect/sing-box";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Helper,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvCheck {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvReport {
    pub role: Role,
    pub engine_path: PathBuf,
    pub engine_version: String,
    pub checks: Vec<EnvCheck>,
}

#[derive(Debug, Clone)]
pub struct EnvContext {
    pub is_linux: bool,
    pub uid: u32,
    pub engine_path_env: Option<PathBuf>,
    pub path_env: Option<OsString>,
    pub data_dir: PathBuf,
    pub system_engine_path: PathBuf,
    pub helper_socket_path: Option<PathBuf>,
}

impl EnvContext {
    pub fn from_system() -> Result<Self, AppError> {
        let paths = AppPaths::resolve()?;
        let engine_path_env = std::env::var_os("VPNC_ENGINE_PATH")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Ok(Self {
            is_linux: cfg!(target_os = "linux"),
            uid: current_uid(),
            engine_path_env,
            path_env: std::env::var_os("PATH"),
            data_dir: paths.data_dir,
            system_engine_path: PathBuf::from(SYSTEM_ENGINE_PATH),
            helper_socket_path: Some(PathBuf::from(crate::helper_proto::DEFAULT_SOCKET_PATH)),
        })
    }
}

pub fn validate(role: Role) -> Result<EnvReport, AppError> {
    let ctx = EnvContext::from_system()?;
    validate_with(role, &ctx)
}

pub fn validate_with(role: Role, ctx: &EnvContext) -> Result<EnvReport, AppError> {
    let mut checks = Vec::new();

    if !ctx.is_linux {
        return Err(AppError::new(ErrorCode::EnvUnsupported)
            .with_param("reason", "only Linux is supported"));
    }
    checks.push(EnvCheck {
        name: "os_linux",
        ok: true,
        detail: "linux".to_string(),
    });

    if role == Role::Client && ctx.uid == 0 {
        return Err(AppError::new(ErrorCode::EnvUnsupported)
            .with_param("reason", "client must not run as root"));
    }
    checks.push(EnvCheck {
        name: "non_root_client",
        ok: true,
        detail: format!("uid={}", ctx.uid),
    });

    let engine_path = discover_engine(role, ctx)
        .ok_or_else(|| AppError::new(ErrorCode::EngineNotFound).with_param("binary", "sing-box"))?;
    checks.push(EnvCheck {
        name: "engine_discover",
        ok: true,
        detail: engine_path.display().to_string(),
    });

    let engine_version = check_engine_version(&engine_path)?;
    checks.push(EnvCheck {
        name: "engine_version",
        ok: true,
        detail: engine_version.clone(),
    });

    check_data_dir_writable(&ctx.data_dir)?;
    checks.push(EnvCheck {
        name: "data_dir_writable",
        ok: true,
        detail: ctx.data_dir.display().to_string(),
    });

    if role == Role::Client {
        if let Some(ref sock_path) = ctx.helper_socket_path {
            check_helper_reachable(sock_path)?;
            checks.push(EnvCheck {
                name: "helper_reachable",
                ok: true,
                detail: sock_path.display().to_string(),
            });
        } else {
            checks.push(EnvCheck {
                name: "helper_reachable",
                ok: true,
                detail: "skipped".to_string(),
            });
        }
    } else {
        checks.push(EnvCheck {
            name: "helper_reachable",
            ok: true,
            detail: "not required for helper".to_string(),
        });
    }

    Ok(EnvReport {
        role,
        engine_path,
        engine_version,
        checks,
    })
}

fn discover_engine(role: Role, ctx: &EnvContext) -> Option<PathBuf> {
    if role == Role::Client {
        if let Some(ref p) = ctx.engine_path_env {
            if is_executable_file(p) {
                return Some(p.clone());
            }
        }
    }

    if is_executable_file(&ctx.system_engine_path) {
        return Some(ctx.system_engine_path.clone());
    }

    if let Some(ref path_env) = ctx.path_env {
        for dir in std::env::split_paths(path_env) {
            let candidate = dir.join("sing-box");
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn check_engine_version(engine_path: &Path) -> Result<String, AppError> {
    let output = Command::new(engine_path)
        .arg("version")
        .output()
        .map_err(|err| {
            AppError::new(ErrorCode::EngineVersionUnsupported)
                .with_param("reason", "failed to execute engine")
                .with_source(err)
        })?;

    if !output.status.success() {
        return Err(AppError::new(ErrorCode::EngineVersionUnsupported)
            .with_param("reason", "engine version exited non-zero"));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let version_str = extract_semver(&stdout).ok_or_else(|| {
        AppError::new(ErrorCode::EngineVersionUnsupported)
            .with_param("reason", "unparseable engine version")
    })?;

    let ver = parse_semver(&version_str).ok_or_else(|| {
        AppError::new(ErrorCode::EngineVersionUnsupported).with_param("version", &version_str)
    })?;
    let min = parse_semver(ENGINE_MIN_VERSION).expect("valid ENGINE_MIN_VERSION");
    let max = parse_semver(ENGINE_MAX_TESTED).expect("valid ENGINE_MAX_TESTED");

    if ver < min || ver > max {
        return Err(AppError::new(ErrorCode::EngineVersionUnsupported)
            .with_param("version", &version_str)
            .with_param("min", ENGINE_MIN_VERSION)
            .with_param("max", ENGINE_MAX_TESTED));
    }

    Ok(version_str)
}

fn extract_semver(output: &str) -> Option<String> {
    for line in output.lines() {
        for word in line.split_whitespace() {
            let trimmed = word.trim_start_matches('v');
            if parse_semver(trimmed).is_some() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn parse_semver(s: &str) -> Option<(u64, u64, u64)> {
    let core = s.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn check_data_dir_writable(data_dir: &Path) -> Result<(), AppError> {
    ensure_dir_0700(data_dir)?;
    let probe = data_dir.join(format!(".vpnc-write-probe-{}", std::process::id()));
    fs::write(&probe, b"ok")?;
    fs::remove_file(&probe)?;
    Ok(())
}

fn check_helper_reachable(socket_path: &Path) -> Result<(), AppError> {
    if !socket_path.exists() {
        return Err(AppError::new(ErrorCode::HelperNotInstalled));
    }

    #[cfg(not(unix))]
    {
        Err(AppError::new(ErrorCode::EnvUnsupported)
            .with_param("reason", "unix sockets are only supported on unix"))
    }

    #[cfg(unix)]
    {
        use crate::helper_proto::{
            read_frame_sync, write_frame_sync, HelperRequest, HelperResponse, HelperWireRequest,
            HELPER_CONNECT_TIMEOUT, PROTOCOL_VERSION,
        };
        use std::os::unix::net::UnixStream;

        let mut stream = UnixStream::connect(socket_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                AppError::new(ErrorCode::HelperNotInstalled).with_source(e)
            } else {
                AppError::new(ErrorCode::HelperUnreachable)
                    .with_param("reason", "helper connect failed")
                    .with_source(e)
            }
        })?;
        let _ = stream.set_read_timeout(Some(HELPER_CONNECT_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HELPER_CONNECT_TIMEOUT));

        let wire = HelperWireRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: uuid::Uuid::new_v4().to_string(),
            request: HelperRequest::Hello,
        };
        let payload = serde_json::to_vec(&wire).map_err(|e| {
            AppError::new(ErrorCode::Internal)
                .with_param("reason", "serialize hello")
                .with_source(e)
        })?;
        write_frame_sync(&mut stream, &payload)?;
        let resp_bytes = read_frame_sync(&mut stream)?;
        let resp: HelperResponse = serde_json::from_slice(&resp_bytes).map_err(|e| {
            AppError::new(ErrorCode::HelperUnreachable)
                .with_param("reason", "invalid helper hello response")
                .with_source(e)
        })?;
        match resp {
            HelperResponse::Hello { .. } => Ok(()),
            HelperResponse::Error {
                code,
                params,
                retryable,
            } => {
                let mut err = AppError::new(code);
                for (k, v) in params {
                    err = err.with_param(k, v);
                }
                if retryable {
                    err = err.with_retryable(true);
                }
                Err(err)
            }
            _ => Err(AppError::new(ErrorCode::HelperUnreachable)
                .with_param("reason", "unexpected helper hello response")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn write_stub_engine(dir: &Path, name: &str, version_output: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        let script = format!("#!/bin/sh\necho \"{version_output}\"\n");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    #[test]
    fn client_with_uid_zero_gives_env_unsupported() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = EnvContext {
            is_linux: true,
            uid: 0,
            engine_path_env: None,
            path_env: None,
            data_dir: tmp.path().join("data"),
            system_engine_path: tmp.path().join("missing-sing-box"),
            helper_socket_path: None,
        };

        let err = validate_with(Role::Client, &ctx).unwrap_err();
        assert_eq!(err.code, ErrorCode::EnvUnsupported);
    }

    #[cfg(unix)]
    #[test]
    fn missing_engine_gives_engine_not_found() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = EnvContext {
            is_linux: true,
            uid: 1000,
            engine_path_env: Some(tmp.path().join("nope")),
            path_env: Some(OsString::from(tmp.path().as_os_str())),
            data_dir: tmp.path().join("data"),
            system_engine_path: tmp.path().join("also-nope"),
            helper_socket_path: None,
        };

        let err = validate_with(Role::Client, &ctx).unwrap_err();
        assert_eq!(err.code, ErrorCode::EngineNotFound);
    }

    #[cfg(unix)]
    #[test]
    fn stub_engine_reporting_0_0_1_gives_version_unsupported() {
        let tmp = tempfile::tempdir().unwrap();
        let engine = write_stub_engine(tmp.path(), "sing-box", "sing-box version 0.0.1");
        let ctx = EnvContext {
            is_linux: true,
            uid: 1000,
            engine_path_env: Some(engine),
            path_env: None,
            data_dir: tmp.path().join("data"),
            system_engine_path: tmp.path().join("missing"),
            helper_socket_path: None,
        };

        let err = validate_with(Role::Client, &ctx).unwrap_err();
        assert_eq!(err.code, ErrorCode::EngineVersionUnsupported);
    }

    #[cfg(unix)]
    #[test]
    fn valid_stub_engine_passes_all_checks() {
        let tmp = tempfile::tempdir().unwrap();
        let engine = write_stub_engine(
            tmp.path(),
            "sing-box",
            &format!("sing-box version {ENGINE_MIN_VERSION}"),
        );
        let ctx = EnvContext {
            is_linux: true,
            uid: 1000,
            engine_path_env: Some(engine.clone()),
            path_env: None,
            data_dir: tmp.path().join("data"),
            system_engine_path: tmp.path().join("missing"),
            helper_socket_path: None,
        };

        let report = validate_with(Role::Client, &ctx).unwrap();
        assert_eq!(report.engine_path, engine);
        assert_eq!(report.engine_version, ENGINE_MIN_VERSION);
        assert_eq!(report.checks.len(), 6);
        assert!(report.checks.iter().all(|c| c.ok));
    }

    #[cfg(unix)]
    #[test]
    fn helper_ignores_vpnc_engine_path_override() {
        let tmp = tempfile::tempdir().unwrap();
        let override_engine = write_stub_engine(
            tmp.path(),
            "override-sing-box",
            &format!("sing-box version {ENGINE_MIN_VERSION}"),
        );
        let ctx = EnvContext {
            is_linux: true,
            uid: 0,
            engine_path_env: Some(override_engine),
            path_env: None,
            data_dir: tmp.path().join("data"),
            system_engine_path: tmp.path().join("missing"),
            helper_socket_path: None,
        };

        let err = validate_with(Role::Helper, &ctx).unwrap_err();
        assert_eq!(err.code, ErrorCode::EngineNotFound);
    }

    #[cfg(unix)]
    #[test]
    fn client_missing_and_unreachable_helper_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let engine = write_stub_engine(
            tmp.path(),
            "sing-box",
            &format!("sing-box version {ENGINE_MIN_VERSION}"),
        );
        let sock = tmp.path().join("helper.sock");

        // Absent socket -> HELPER_NOT_INSTALLED
        let ctx_missing = EnvContext {
            is_linux: true,
            uid: 1000,
            engine_path_env: Some(engine.clone()),
            path_env: None,
            data_dir: tmp.path().join("data"),
            system_engine_path: tmp.path().join("missing"),
            helper_socket_path: Some(sock.clone()),
        };
        let err = validate_with(Role::Client, &ctx_missing).unwrap_err();
        assert_eq!(err.code, ErrorCode::HelperNotInstalled);

        // Present socket file but nobody listening -> HELPER_UNREACHABLE
        {
            let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        }
        assert!(sock.exists());
        let err = validate_with(Role::Client, &ctx_missing).unwrap_err();
        assert_eq!(err.code, ErrorCode::HelperUnreachable);
    }
}
