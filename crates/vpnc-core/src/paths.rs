use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{AppError, ErrorCode};

const APP_DIR: &str = "vpnconnect";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
}

impl AppPaths {
    pub fn resolve() -> Result<Self, AppError> {
        Self::resolve_with(
            |key| std::env::var_os(key).map(PathBuf::from),
            current_uid(),
        )
    }

    pub fn resolve_and_ensure() -> Result<Self, AppError> {
        let paths = Self::resolve()?;
        paths.ensure_dirs()?;
        Ok(paths)
    }

    pub fn ensure_dirs(&self) -> Result<(), AppError> {
        ensure_dir_0700(&self.config_dir)?;
        ensure_dir_0700(&self.data_dir)?;
        ensure_dir_0700(&self.state_dir)?;
        ensure_dir_0700(&self.runtime_dir)?;
        Ok(())
    }

    fn resolve_with<F>(get_env: F, uid: u32) -> Result<Self, AppError>
    where
        F: Fn(&str) -> Option<PathBuf>,
    {
        if let Some(vpnc_home) = non_empty_path(get_env("VPNC_HOME")) {
            return Ok(Self {
                config_dir: vpnc_home.join("config").join(APP_DIR),
                data_dir: vpnc_home.join("data").join(APP_DIR),
                state_dir: vpnc_home.join("state").join(APP_DIR),
                runtime_dir: vpnc_home.join("run").join(APP_DIR),
            });
        }

        let home = non_empty_path(get_env("HOME")).ok_or_else(|| {
            AppError::new(ErrorCode::EnvUnsupported).with_param("reason", "HOME is not set")
        })?;

        let config_base =
            non_empty_path(get_env("XDG_CONFIG_HOME")).unwrap_or_else(|| home.join(".config"));
        let data_base = non_empty_path(get_env("XDG_DATA_HOME"))
            .unwrap_or_else(|| home.join(".local").join("share"));
        let state_base = non_empty_path(get_env("XDG_STATE_HOME"))
            .unwrap_or_else(|| home.join(".local").join("state"));
        let runtime_dir = non_empty_path(get_env("XDG_RUNTIME_DIR"))
            .map(|p| p.join(APP_DIR))
            .unwrap_or_else(|| std::env::temp_dir().join(format!("{APP_DIR}-{uid}")));

        Ok(Self {
            config_dir: config_base.join(APP_DIR),
            data_dir: data_base.join(APP_DIR),
            state_dir: state_base.join(APP_DIR),
            runtime_dir,
        })
    }
}

fn non_empty_path(val: Option<PathBuf>) -> Option<PathBuf> {
    val.filter(|p| !p.as_os_str().is_empty())
}

pub fn ensure_dir_0700(path: &Path) -> Result<(), AppError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        // Explicitly set 0700 so umask cannot widen or alter existing dir permissions.
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)?;
    }
    Ok(())
}

pub fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and is always safe to call.
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        1000
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn vpnc_home_overrides_xdg_dirs() {
        let vars = HashMap::from([
            ("VPNC_HOME", PathBuf::from("/tmp/vpnc-test-home")),
            ("HOME", PathBuf::from("/home/alice")),
            ("XDG_CONFIG_HOME", PathBuf::from("/should/not/be/used")),
        ]);
        let paths = AppPaths::resolve_with(|k| vars.get(k).cloned(), 1000).unwrap();
        assert_eq!(
            paths.config_dir,
            PathBuf::from("/tmp/vpnc-test-home/config/vpnconnect")
        );
        assert_eq!(
            paths.data_dir,
            PathBuf::from("/tmp/vpnc-test-home/data/vpnconnect")
        );
        assert_eq!(
            paths.state_dir,
            PathBuf::from("/tmp/vpnc-test-home/state/vpnconnect")
        );
        assert_eq!(
            paths.runtime_dir,
            PathBuf::from("/tmp/vpnc-test-home/run/vpnconnect")
        );
    }

    #[test]
    fn xdg_defaults_when_vpnc_home_unset() {
        let vars = HashMap::from([("HOME", PathBuf::from("/home/alice"))]);
        let paths = AppPaths::resolve_with(|k| vars.get(k).cloned(), 1000).unwrap();
        assert_eq!(
            paths.config_dir,
            PathBuf::from("/home/alice/.config/vpnconnect")
        );
        assert_eq!(
            paths.data_dir,
            PathBuf::from("/home/alice/.local/share/vpnconnect")
        );
        assert_eq!(
            paths.state_dir,
            PathBuf::from("/home/alice/.local/state/vpnconnect")
        );
    }

    #[cfg(unix)]
    #[test]
    fn created_directories_have_mode_0700() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let vars = HashMap::from([("VPNC_HOME", tmp.path().to_path_buf())]);
        let paths = AppPaths::resolve_with(|k| vars.get(k).cloned(), 1000).unwrap();
        paths.ensure_dirs().unwrap();

        for dir in [
            &paths.config_dir,
            &paths.data_dir,
            &paths.state_dir,
            &paths.runtime_dir,
        ] {
            let mode = fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "dir {} has mode {:o}", dir.display(), mode);
        }
    }
}
