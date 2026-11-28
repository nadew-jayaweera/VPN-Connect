use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use rusqlite::{Connection, Transaction, TransactionBehavior};

use crate::error::{AppError, ErrorCode};
use crate::paths::{ensure_dir_0700, AppPaths};

pub const DB_FILE_NAME: &str = "vpnconnect.db";
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

const MIGRATION_1: &str = r#"
CREATE TABLE setting (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE profile (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    protocol TEXT NOT NULL CHECK (protocol IN ('vless', 'vmess', 'trojan', 'shadowsocks')),
    host TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    user_id TEXT NULL,
    password TEXT NULL,
    ss_method TEXT NULL,
    vmess_security TEXT NULL CHECK (
        vmess_security IS NULL OR vmess_security IN ('auto', 'aes-128-gcm', 'chacha20-poly1305', 'none')
    ),
    flow TEXT NULL,
    transport TEXT NOT NULL DEFAULT 'tcp' CHECK (transport IN ('tcp', 'ws', 'grpc', 'httpupgrade')),
    transport_host TEXT NULL,
    transport_path TEXT NULL,
    grpc_service_name TEXT NULL,
    security TEXT NOT NULL DEFAULT 'none' CHECK (security IN ('none', 'tls', 'reality')),
    sni TEXT NULL,
    alpn TEXT NULL,
    fingerprint TEXT NULL,
    allow_insecure INTEGER NOT NULL DEFAULT 0 CHECK (allow_insecure IN (0, 1)),
    reality_public_key TEXT NULL,
    reality_short_id TEXT NULL,
    dedupe_key TEXT NOT NULL,
    sort_order INTEGER NOT NULL,
    import_source TEXT NOT NULL CHECK (import_source IN ('clipboard', 'qr', 'file', 'text', 'manual')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_connected_at INTEGER NULL,
    deleted_at INTEGER NULL
);

CREATE UNIQUE INDEX idx_profile_dedupe_key_active
ON profile(dedupe_key)
WHERE deleted_at IS NULL;

CREATE TABLE connection_session (
    id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL REFERENCES profile(id),
    mode TEXT NOT NULL CHECK (mode IN ('tun', 'proxy')),
    started_at INTEGER NOT NULL,
    verified_at INTEGER NULL,
    ended_at INTEGER NULL,
    end_reason TEXT NULL CHECK (
        end_reason IS NULL OR end_reason IN (
            'user', 'switch', 'engine_crash', 'verify_failed',
            'connect_failed', 'app_exit', 'helper_restart'
        )
    ),
    error_code TEXT NULL,
    exit_ip TEXT NULL,
    spec_hash TEXT NULL
);

CREATE TABLE test_result (
    id TEXT PRIMARY KEY,
    session_id TEXT NULL REFERENCES connection_session(id),
    kind TEXT NOT NULL CHECK (kind IN ('ping', 'speed')),
    started_at INTEGER NOT NULL,
    finished_at INTEGER NOT NULL,
    through_tunnel INTEGER NOT NULL CHECK (through_tunnel IN (0, 1)),
    ok INTEGER NOT NULL CHECK (ok IN (0, 1)),
    error_code TEXT NULL,
    ping_median_ms REAL NULL,
    ping_min_ms REAL NULL,
    ping_max_ms REAL NULL,
    ping_loss_percent REAL NULL,
    download_mbps REAL NULL,
    upload_mbps REAL NULL,
    bytes_transferred INTEGER NULL
);

CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    event TEXT NOT NULL CHECK (event IN (
        'profile_imported', 'profile_created', 'profile_updated', 'profile_deleted',
        'connect_requested', 'connected', 'connect_failed',
        'disconnect_requested', 'disconnected',
        'switch_started', 'switch_rolled_back', 'switch_failed',
        'engine_crashed', 'teardown_incomplete', 'repair_run',
        'setting_changed', 'test_run', 'helper_installed', 'helper_uninstalled'
    )),
    profile_id TEXT NULL,
    session_id TEXT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('ok', 'error')),
    error_code TEXT NULL,
    detail TEXT NULL
);

CREATE TRIGGER audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
"#;

const MIGRATIONS: &[(u32, &str)] = &[(1, MIGRATION_1)];

pub struct Store {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open_in_paths(paths: &AppPaths) -> Result<Self, AppError> {
        Self::open(&paths.data_dir.join(DB_FILE_NAME))
    }

    pub fn open(db_path: &Path) -> Result<Self, AppError> {
        if let Some(parent) = db_path.parent() {
            ensure_dir_0700(parent)?;
        }

        let conn = Connection::open(db_path)?;
        set_file_mode_0600(db_path)?;

        conn.busy_timeout(Duration::from_millis(5000))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;

        let store = Self {
            path: db_path.to_path_buf(),
            conn: Mutex::new(conn),
        };
        store.migrate()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn schema_version(&self) -> Result<u32, AppError> {
        self.read(|conn| {
            let v: u32 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
            Ok(v)
        })
    }

    pub fn migrate(&self) -> Result<(), AppError> {
        let current = self.schema_version()?;
        if current >= CURRENT_SCHEMA_VERSION {
            return Ok(());
        }

        self.write_tx(|tx| {
            let version: u32 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
            for &(target_version, sql) in MIGRATIONS {
                if version < target_version {
                    tx.execute_batch(sql)?;
                    tx.pragma_update(None, "user_version", target_version)?;
                }
            }
            Ok(())
        })
    }

    pub fn read<T, F>(&self, f: F) -> Result<T, AppError>
    where
        F: FnOnce(&Connection) -> Result<T, AppError>,
    {
        let guard = self
            .conn
            .lock()
            .map_err(|_| AppError::new(ErrorCode::Internal))?;
        f(&guard)
    }

    pub fn write_tx<T, F>(&self, f: F) -> Result<T, AppError>
    where
        F: FnOnce(&Transaction<'_>) -> Result<T, AppError>,
    {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| AppError::new(ErrorCode::Internal))?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let res = f(&tx)?;
        tx.commit()?;
        Ok(res)
    }
}

fn set_file_mode_0600(path: &Path) -> Result<(), AppError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_applies_on_empty_db_and_is_noop_on_rerun() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("data").join(DB_FILE_NAME);

        let store = Store::open(&db_path).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(store.schema_version().unwrap() as usize, MIGRATIONS.len());

        // Rerun migrate() and reopen must remain at version 1 and succeed.
        store.migrate().unwrap();
        drop(store);
        let reopened = Store::open(&db_path).unwrap();
        assert_eq!(reopened.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    }

    #[cfg(unix)]
    #[test]
    fn db_file_mode_is_0600() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("data").join(DB_FILE_NAME);
        let _store = Store::open(&db_path).unwrap();

        let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn raw_update_and_delete_on_audit_log_fail() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join(DB_FILE_NAME);
        let store = Store::open(&db_path).unwrap();

        store
            .write_tx(|tx| {
                tx.execute(
                    "INSERT INTO audit_log (at, event, outcome, detail) VALUES (1, 'repair_run', 'ok', 'test')",
                    [],
                )?;
                Ok(())
            })
            .unwrap();

        let upd = store.write_tx(|tx| {
            tx.execute("UPDATE audit_log SET detail = 'tamper'", [])?;
            Ok(())
        });
        assert!(upd.is_err());

        let del = store.write_tx(|tx| {
            tx.execute("DELETE FROM audit_log", [])?;
            Ok(())
        });
        assert!(del.is_err());
    }

    #[test]
    fn foreign_key_violation_on_connection_session() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join(DB_FILE_NAME);
        let store = Store::open(&db_path).unwrap();

        let err = store
            .write_tx(|tx| {
                tx.execute(
                    "INSERT INTO connection_session (id, profile_id, mode, started_at) VALUES ('s1', 'missing-profile', 'tun', 1000)",
                    [],
                )?;
                Ok(())
            })
            .unwrap_err();

        assert_eq!(err.code, ErrorCode::StorageError);
    }
}
