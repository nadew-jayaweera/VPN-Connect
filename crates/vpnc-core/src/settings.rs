use std::collections::BTreeMap;
use std::sync::Arc;

use rusqlite::{params, OptionalExtension, Transaction};
use url::Url;

use crate::audit::{append_in_tx, AuditEvent, AuditOutcome, NewAuditEntry};
use crate::clock::Clock;
use crate::error::{AppError, ErrorCode};
use crate::i18n::{I18n, Language};
use crate::store::Store;

pub const SETTING_KEYS: &[&str] = &[
    "language",
    "connection_mode",
    "proxy_port",
    "probe_url",
    "probe_fallback_url",
    "exit_ip_enabled",
    "exit_ip_url",
    "auto_ping_after_connect",
    "speed_download_url",
    "speed_upload_url",
    "speed_data_cap_mib",
    "rollback_on_switch_failure",
    "last_profile_id",
];

pub struct SettingsRepo<'a> {
    store: &'a Store,
    clock: &'a dyn Clock,
    lang_env: Option<String>,
    i18n: Option<Arc<I18n>>,
}

impl<'a> SettingsRepo<'a> {
    pub fn new(store: &'a Store, clock: &'a dyn Clock) -> Self {
        Self {
            store,
            clock,
            lang_env: std::env::var("LANG").ok(),
            i18n: None,
        }
    }

    pub fn with_lang_env(store: &'a Store, clock: &'a dyn Clock, lang_env: Option<String>) -> Self {
        Self {
            store,
            clock,
            lang_env,
            i18n: None,
        }
    }

    pub fn with_i18n(mut self, i18n: Arc<I18n>) -> Self {
        self.i18n = Some(i18n);
        self
    }

    pub fn get_all(&self) -> Result<BTreeMap<String, String>, AppError> {
        let mut map = BTreeMap::new();
        for &key in SETTING_KEYS {
            map.insert(key.to_string(), self.default_for(key));
        }

        self.store.read(|conn| {
            let mut stmt = conn.prepare("SELECT key, value FROM setting")?;
            let rows = stmt.query_map([], |row| {
                let k: String = row.get(0)?;
                let v: String = row.get(1)?;
                Ok((k, v))
            })?;
            for row in rows {
                let (k, v) = row?;
                if SETTING_KEYS.contains(&k.as_str()) {
                    map.insert(k, v);
                }
            }
            Ok(map)
        })
    }

    pub fn get(&self, key: &str) -> Result<String, AppError> {
        if !SETTING_KEYS.contains(&key) {
            return Err(setting_invalid(key));
        }

        let stored = self.store.read(|conn| {
            let val = conn
                .query_row(
                    "SELECT value FROM setting WHERE key = ?1",
                    params![key],
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            Ok(val)
        })?;

        Ok(stored.unwrap_or_else(|| self.default_for(key)))
    }

    pub fn set(&self, key: &str, value: &str) -> Result<(), AppError> {
        validate_static(key, value)?;

        let now = self.clock.now_ms();
        self.store.write_tx(|tx| {
            if key == "last_profile_id" && value != "none" {
                let exists = profile_exists_in_tx(tx, value)?;
                if !exists {
                    return Err(setting_invalid(key));
                }
            }

            tx.execute(
                "INSERT INTO setting (key, value, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET
                     value = excluded.value,
                     updated_at = excluded.updated_at",
                params![key, value, now],
            )?;

            append_in_tx(
                tx,
                now,
                &NewAuditEntry {
                    event: AuditEvent::SettingChanged,
                    profile_id: None,
                    session_id: None,
                    outcome: AuditOutcome::Ok,
                    error_code: None,
                    detail: Some(key.to_string()),
                },
            )?;
            Ok(())
        })?;

        if key == "language" {
            if let (Some(ref i18n), Some(lang)) = (&self.i18n, Language::from_code(value)) {
                i18n.set_language(lang);
            }
        }

        Ok(())
    }

    fn default_for(&self, key: &str) -> String {
        match key {
            "language" => default_language(self.lang_env.as_deref()).to_string(),
            "connection_mode" => "tun".to_string(),
            "proxy_port" => "2080".to_string(),
            "probe_url" => "https://www.gstatic.com/generate_204".to_string(),
            "probe_fallback_url" => "https://cp.cloudflare.com/generate_204".to_string(),
            "exit_ip_enabled" => "true".to_string(),
            "exit_ip_url" => "https://api.ipify.org".to_string(),
            "auto_ping_after_connect" => "true".to_string(),
            "speed_download_url" => {
                "https://speed.cloudflare.com/__down?bytes=100000000".to_string()
            }
            "speed_upload_url" => "https://speed.cloudflare.com/__up".to_string(),
            "speed_data_cap_mib" => "200".to_string(),
            "rollback_on_switch_failure" => "true".to_string(),
            "last_profile_id" => "none".to_string(),
            _ => String::new(),
        }
    }
}

pub fn default_language(lang_env: Option<&str>) -> &'static str {
    match lang_env {
        Some(lang) if lang.to_ascii_lowercase().starts_with("fr") => "fr",
        _ => "en",
    }
}

fn setting_invalid(key: &str) -> AppError {
    AppError::new(ErrorCode::SettingInvalid).with_param("key", key)
}

fn validate_static(key: &str, value: &str) -> Result<(), AppError> {
    match key {
        "language" => match value {
            "en" | "fr" => Ok(()),
            _ => Err(setting_invalid(key)),
        },
        "connection_mode" => match value {
            "tun" | "proxy" => Ok(()),
            _ => Err(setting_invalid(key)),
        },
        "proxy_port" => {
            let port = value.parse::<u16>().map_err(|_| setting_invalid(key))?;
            if (1024..=65535).contains(&port) {
                Ok(())
            } else {
                Err(setting_invalid(key))
            }
        }
        "probe_url" | "probe_fallback_url" | "exit_ip_url" | "speed_download_url"
        | "speed_upload_url" => validate_endpoint_url(key, value),
        "exit_ip_enabled" | "auto_ping_after_connect" | "rollback_on_switch_failure" => match value
        {
            "true" | "false" => Ok(()),
            _ => Err(setting_invalid(key)),
        },
        "speed_data_cap_mib" => {
            let cap = value.parse::<u32>().map_err(|_| setting_invalid(key))?;
            if (10..=1000).contains(&cap) {
                Ok(())
            } else {
                Err(setting_invalid(key))
            }
        }
        "last_profile_id" => {
            if value.is_empty() {
                Err(setting_invalid(key))
            } else {
                Ok(())
            }
        }
        _ => Err(setting_invalid(key)),
    }
}

fn validate_endpoint_url(key: &str, value: &str) -> Result<(), AppError> {
    let parsed = Url::parse(value).map_err(|_| setting_invalid(key))?;
    let host = parsed.host_str().ok_or_else(|| setting_invalid(key))?;
    if parsed.scheme() == "https" {
        return Ok(());
    }
    if cfg!(feature = "testkit") && parsed.scheme() == "http" && host == "127.0.0.1" {
        return Ok(());
    }
    Err(setting_invalid(key))
}

fn profile_exists_in_tx(tx: &Transaction<'_>, profile_id: &str) -> Result<bool, AppError> {
    let found: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM profile WHERE id = ?1 AND deleted_at IS NULL",
            params![profile_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditRepo;
    use crate::clock::SystemClock;
    use crate::store::DB_FILE_NAME;
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn table_driven_defaults_and_invalid_values() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap();
        let clock = SystemClock;
        let repo = SettingsRepo::with_lang_env(&store, &clock, Some("en_US.UTF-8".into()));

        let cases: &[(&str, &str, &[&str])] = &[
            ("language", "en", &["de", "es", ""]),
            ("connection_mode", "tun", &["socks", "auto", ""]),
            ("proxy_port", "2080", &["80", "1023", "65536", "abc"]),
            (
                "probe_url",
                "https://www.gstatic.com/generate_204",
                &["http://example.com", "not-a-url", "ftp://example.com"],
            ),
            (
                "probe_fallback_url",
                "https://cp.cloudflare.com/generate_204",
                &["http://cp.cloudflare.com", "https://"],
            ),
            ("exit_ip_enabled", "true", &["1", "yes", ""]),
            (
                "exit_ip_url",
                "https://api.ipify.org",
                &["http://api.ipify.org", "bad"],
            ),
            ("auto_ping_after_connect", "true", &["0", "nope"]),
            (
                "speed_download_url",
                "https://speed.cloudflare.com/__down?bytes=100000000",
                &["http://speed.cloudflare.com", ""],
            ),
            (
                "speed_upload_url",
                "https://speed.cloudflare.com/__up",
                &["http://speed.cloudflare.com", "ws://host"],
            ),
            ("speed_data_cap_mib", "200", &["9", "1001", "-1", "mb"]),
            ("rollback_on_switch_failure", "true", &["TRUE", "falsee"]),
            ("last_profile_id", "none", &["", "non-existent-id"]),
        ];

        assert_eq!(cases.len(), SETTING_KEYS.len());

        let all = repo.get_all().unwrap();
        for &(key, expected_default, invalid_values) in cases {
            assert_eq!(repo.get(key).unwrap(), expected_default, "key={key}");
            assert_eq!(all.get(key).map(String::as_str), Some(expected_default));

            for &bad in invalid_values {
                let err = repo.set(key, bad).unwrap_err();
                assert_eq!(err.code, ErrorCode::SettingInvalid, "key={key} bad={bad}");
                assert_eq!(err.params.get("key").map(String::as_str), Some(key));
            }
        }
    }

    #[test]
    fn language_default_depends_on_lang_env() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap();
        let clock = SystemClock;

        let fr_repo = SettingsRepo::with_lang_env(&store, &clock, Some("fr_FR.UTF-8".into()));
        assert_eq!(fr_repo.get("language").unwrap(), "fr");

        let de_repo = SettingsRepo::with_lang_env(&store, &clock, Some("de_DE.UTF-8".into()));
        assert_eq!(de_repo.get("language").unwrap(), "en");
    }

    #[test]
    fn set_persists_and_appends_audit_setting_changed() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap();
        let clock = SystemClock;
        let settings = SettingsRepo::with_lang_env(&store, &clock, None);
        let audit = AuditRepo::new(&store, &clock);

        settings.set("proxy_port", "3080").unwrap();
        assert_eq!(settings.get("proxy_port").unwrap(), "3080");

        let entries = audit.list(10, None).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].event, AuditEvent::SettingChanged);
        assert_eq!(entries[0].outcome, AuditOutcome::Ok);
        assert_eq!(entries[0].detail.as_deref(), Some("proxy_port"));
    }

    #[test]
    fn concurrency_8_threads_for_5_seconds_no_busy_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = Arc::new(tmp.path().join(DB_FILE_NAME));
        // Initialize schema before spawning threads.
        let _init = Store::open(&db_path).unwrap();

        let mut handles = Vec::new();
        for tid in 0..8u32 {
            let path = Arc::clone(&db_path);
            handles.push(thread::spawn(move || {
                let store = Store::open(&path).unwrap();
                let clock = SystemClock;
                let settings = SettingsRepo::with_lang_env(&store, &clock, None);
                let audit = AuditRepo::new(&store, &clock);

                let start = Instant::now();
                let mut count = 0usize;
                while start.elapsed() < Duration::from_secs(5) {
                    let port = 2000 + ((tid as usize * 100 + count) % 1000);
                    settings.set("proxy_port", &port.to_string()).unwrap();
                    audit
                        .append(&NewAuditEntry {
                            event: AuditEvent::RepairRun,
                            profile_id: None,
                            session_id: None,
                            outcome: AuditOutcome::Ok,
                            error_code: None,
                            detail: Some(format!("worker-{tid}")),
                        })
                        .unwrap();
                    count += 1;
                }
                count
            }));
        }

        let mut total_ops = 0usize;
        for h in handles {
            total_ops += h.join().expect("worker thread panicked");
        }
        assert!(total_ops > 0);

        let verify_store = Store::open(&db_path).unwrap();
        let audit_count: i64 = verify_store
            .read(|conn| {
                let c: i64 =
                    conn.query_row("SELECT COUNT(*) FROM audit_log", [], |row| row.get(0))?;
                Ok(c)
            })
            .unwrap();
        // Each iteration wrote 1 setting_changed audit + 1 repair_run audit.
        assert_eq!(audit_count as usize, total_ops * 2);
    }

    #[test]
    fn setting_language_updates_wired_i18n() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap();
        let clock = SystemClock;
        let i18n = Arc::new(I18n::new(Language::En));
        let mut rx = i18n.subscribe();
        let settings =
            SettingsRepo::with_lang_env(&store, &clock, None).with_i18n(Arc::clone(&i18n));

        assert_eq!(i18n.language(), Language::En);
        settings.set("language", "fr").unwrap();
        assert_eq!(i18n.language(), Language::Fr);
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), Language::Fr);
    }
}
