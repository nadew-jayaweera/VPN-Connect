use rusqlite::{params, Transaction};

use crate::clock::Clock;
use crate::error::{AppError, ErrorCode};
use crate::store::Store;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEvent {
    ProfileImported,
    ProfileCreated,
    ProfileUpdated,
    ProfileDeleted,
    ConnectRequested,
    Connected,
    ConnectFailed,
    DisconnectRequested,
    Disconnected,
    SwitchStarted,
    SwitchRolledBack,
    SwitchFailed,
    EngineCrashed,
    TeardownIncomplete,
    RepairRun,
    SettingChanged,
    TestRun,
    HelperInstalled,
    HelperUninstalled,
}

impl AuditEvent {
    pub const fn as_str(self) -> &'static str {
        match self {
            AuditEvent::ProfileImported => "profile_imported",
            AuditEvent::ProfileCreated => "profile_created",
            AuditEvent::ProfileUpdated => "profile_updated",
            AuditEvent::ProfileDeleted => "profile_deleted",
            AuditEvent::ConnectRequested => "connect_requested",
            AuditEvent::Connected => "connected",
            AuditEvent::ConnectFailed => "connect_failed",
            AuditEvent::DisconnectRequested => "disconnect_requested",
            AuditEvent::Disconnected => "disconnected",
            AuditEvent::SwitchStarted => "switch_started",
            AuditEvent::SwitchRolledBack => "switch_rolled_back",
            AuditEvent::SwitchFailed => "switch_failed",
            AuditEvent::EngineCrashed => "engine_crashed",
            AuditEvent::TeardownIncomplete => "teardown_incomplete",
            AuditEvent::RepairRun => "repair_run",
            AuditEvent::SettingChanged => "setting_changed",
            AuditEvent::TestRun => "test_run",
            AuditEvent::HelperInstalled => "helper_installed",
            AuditEvent::HelperUninstalled => "helper_uninstalled",
        }
    }

    pub fn from_db_str(s: &str) -> Result<Self, AppError> {
        match s {
            "profile_imported" => Ok(AuditEvent::ProfileImported),
            "profile_created" => Ok(AuditEvent::ProfileCreated),
            "profile_updated" => Ok(AuditEvent::ProfileUpdated),
            "profile_deleted" => Ok(AuditEvent::ProfileDeleted),
            "connect_requested" => Ok(AuditEvent::ConnectRequested),
            "connected" => Ok(AuditEvent::Connected),
            "connect_failed" => Ok(AuditEvent::ConnectFailed),
            "disconnect_requested" => Ok(AuditEvent::DisconnectRequested),
            "disconnected" => Ok(AuditEvent::Disconnected),
            "switch_started" => Ok(AuditEvent::SwitchStarted),
            "switch_rolled_back" => Ok(AuditEvent::SwitchRolledBack),
            "switch_failed" => Ok(AuditEvent::SwitchFailed),
            "engine_crashed" => Ok(AuditEvent::EngineCrashed),
            "teardown_incomplete" => Ok(AuditEvent::TeardownIncomplete),
            "repair_run" => Ok(AuditEvent::RepairRun),
            "setting_changed" => Ok(AuditEvent::SettingChanged),
            "test_run" => Ok(AuditEvent::TestRun),
            "helper_installed" => Ok(AuditEvent::HelperInstalled),
            "helper_uninstalled" => Ok(AuditEvent::HelperUninstalled),
            _ => Err(AppError::new(ErrorCode::StorageError)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    Ok,
    Error,
}

impl AuditOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            AuditOutcome::Ok => "ok",
            AuditOutcome::Error => "error",
        }
    }

    pub fn from_db_str(s: &str) -> Result<Self, AppError> {
        match s {
            "ok" => Ok(AuditOutcome::Ok),
            "error" => Ok(AuditOutcome::Error),
            _ => Err(AppError::new(ErrorCode::StorageError)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: i64,
    pub at: i64,
    pub event: AuditEvent,
    pub profile_id: Option<String>,
    pub session_id: Option<String>,
    pub outcome: AuditOutcome,
    pub error_code: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewAuditEntry {
    pub event: AuditEvent,
    pub profile_id: Option<String>,
    pub session_id: Option<String>,
    pub outcome: AuditOutcome,
    pub error_code: Option<String>,
    pub detail: Option<String>,
}

pub struct AuditRepo<'a> {
    store: &'a Store,
    clock: &'a dyn Clock,
}

impl<'a> AuditRepo<'a> {
    pub fn new(store: &'a Store, clock: &'a dyn Clock) -> Self {
        Self { store, clock }
    }

    pub fn append(&self, entry: &NewAuditEntry) -> Result<i64, AppError> {
        let now = self.clock.now_ms();
        self.store.write_tx(|tx| append_in_tx(tx, now, entry))
    }

    pub fn list(&self, limit: usize, before_id: Option<i64>) -> Result<Vec<AuditEntry>, AppError> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        self.store.read(|conn| {
            let mut rows = Vec::new();
            if let Some(cursor) = before_id {
                let mut stmt = conn.prepare(
                    "SELECT id, at, event, profile_id, session_id, outcome, error_code, detail
                     FROM audit_log
                     WHERE id < ?1
                     ORDER BY id DESC
                     LIMIT ?2",
                )?;
                let iter = stmt.query_map(params![cursor, limit_i64], map_row)?;
                for row in iter {
                    rows.push(row?);
                }
            } else {
                let mut stmt = conn.prepare(
                    "SELECT id, at, event, profile_id, session_id, outcome, error_code, detail
                     FROM audit_log
                     ORDER BY id DESC
                     LIMIT ?1",
                )?;
                let iter = stmt.query_map(params![limit_i64], map_row)?;
                for row in iter {
                    rows.push(row?);
                }
            }
            Ok(rows)
        })
    }
}

pub(crate) fn append_in_tx(
    tx: &Transaction<'_>,
    at: i64,
    entry: &NewAuditEntry,
) -> Result<i64, AppError> {
    tx.execute(
        "INSERT INTO audit_log (at, event, profile_id, session_id, outcome, error_code, detail)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            at,
            entry.event.as_str(),
            entry.profile_id,
            entry.session_id,
            entry.outcome.as_str(),
            entry.error_code,
            entry.detail,
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEntry> {
    let event_str: String = row.get(2)?;
    let outcome_str: String = row.get(5)?;
    let event = AuditEvent::from_db_str(&event_str).map_err(|_| {
        rusqlite::Error::InvalidColumnType(2, "event".into(), rusqlite::types::Type::Text)
    })?;
    let outcome = AuditOutcome::from_db_str(&outcome_str).map_err(|_| {
        rusqlite::Error::InvalidColumnType(5, "outcome".into(), rusqlite::types::Type::Text)
    })?;

    Ok(AuditEntry {
        id: row.get(0)?,
        at: row.get(1)?,
        event,
        profile_id: row.get(3)?,
        session_id: row.get(4)?,
        outcome,
        error_code: row.get(6)?,
        detail: row.get(7)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::SystemClock;
    use crate::store::DB_FILE_NAME;

    #[test]
    fn append_and_list_with_pagination() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap();
        let clock = SystemClock;
        let repo = AuditRepo::new(&store, &clock);

        let id1 = repo
            .append(&NewAuditEntry {
                event: AuditEvent::RepairRun,
                profile_id: None,
                session_id: None,
                outcome: AuditOutcome::Ok,
                error_code: None,
                detail: Some("first".into()),
            })
            .unwrap();
        let id2 = repo
            .append(&NewAuditEntry {
                event: AuditEvent::SettingChanged,
                profile_id: None,
                session_id: None,
                outcome: AuditOutcome::Ok,
                error_code: None,
                detail: Some("language".into()),
            })
            .unwrap();
        let id3 = repo
            .append(&NewAuditEntry {
                event: AuditEvent::ConnectFailed,
                profile_id: Some("p1".into()),
                session_id: None,
                outcome: AuditOutcome::Error,
                error_code: Some("ENGINE_NOT_FOUND".into()),
                detail: None,
            })
            .unwrap();

        let page1 = repo.list(2, None).unwrap();
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0].id, id3);
        assert_eq!(page1[1].id, id2);

        let page2 = repo.list(2, Some(id2)).unwrap();
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].id, id1);
    }
}
