use rusqlite::{params, Row};

use crate::clock::{Clock, IdGen};
use crate::error::{AppError, ErrorCode};
use crate::store::Store;
use crate::ConnectionMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndReason {
    User,
    Switch,
    EngineCrash,
    VerifyFailed,
    ConnectFailed,
    AppExit,
    HelperRestart,
}

impl EndReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            EndReason::User => "user",
            EndReason::Switch => "switch",
            EndReason::EngineCrash => "engine_crash",
            EndReason::VerifyFailed => "verify_failed",
            EndReason::ConnectFailed => "connect_failed",
            EndReason::AppExit => "app_exit",
            EndReason::HelperRestart => "helper_restart",
        }
    }

    pub fn from_db_str(s: &str) -> Result<Self, AppError> {
        match s {
            "user" => Ok(EndReason::User),
            "switch" => Ok(EndReason::Switch),
            "engine_crash" => Ok(EndReason::EngineCrash),
            "verify_failed" => Ok(EndReason::VerifyFailed),
            "connect_failed" => Ok(EndReason::ConnectFailed),
            "app_exit" => Ok(EndReason::AppExit),
            "helper_restart" => Ok(EndReason::HelperRestart),
            _ => Err(AppError::new(ErrorCode::StorageError)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionSession {
    pub id: String,
    pub profile_id: String,
    pub mode: ConnectionMode,
    pub started_at: i64,
    pub verified_at: Option<i64>,
    pub ended_at: Option<i64>,
    pub end_reason: Option<EndReason>,
    pub error_code: Option<String>,
    pub exit_ip: Option<String>,
    pub spec_hash: Option<String>,
}

pub struct SessionRepo<'a> {
    store: &'a Store,
    clock: &'a dyn Clock,
    id_gen: &'a dyn IdGen,
}

impl<'a> SessionRepo<'a> {
    pub fn new(store: &'a Store, clock: &'a dyn Clock, id_gen: &'a dyn IdGen) -> Self {
        Self {
            store,
            clock,
            id_gen,
        }
    }

    pub fn open(
        &self,
        profile_id: &str,
        mode: ConnectionMode,
        spec_hash: Option<&str>,
    ) -> Result<ConnectionSession, AppError> {
        let id = self.id_gen.next_id();
        let now = self.clock.now_ms();
        self.store.write_tx(|tx| {
            tx.execute(
                "INSERT INTO connection_session (
                    id, profile_id, mode, started_at, verified_at, ended_at,
                    end_reason, error_code, exit_ip, spec_hash
                ) VALUES (?1, ?2, ?3, ?4, NULL, NULL, NULL, NULL, NULL, ?5)",
                params![&id, profile_id, mode.as_str(), now, spec_hash],
            )?;
            Ok(ConnectionSession {
                id,
                profile_id: profile_id.to_string(),
                mode,
                started_at: now,
                verified_at: None,
                ended_at: None,
                end_reason: None,
                error_code: None,
                exit_ip: None,
                spec_hash: spec_hash.map(ToOwned::to_owned),
            })
        })
    }

    pub fn mark_verified(&self, session_id: &str, exit_ip: Option<&str>) -> Result<(), AppError> {
        let now = self.clock.now_ms();
        self.store.write_tx(|tx| {
            tx.execute(
                "UPDATE connection_session SET verified_at = ?2, exit_ip = ?3 WHERE id = ?1",
                params![session_id, now, exit_ip],
            )?;
            Ok(())
        })
    }

    pub fn close(
        &self,
        session_id: &str,
        reason: EndReason,
        error_code: Option<&str>,
    ) -> Result<(), AppError> {
        let now = self.clock.now_ms();
        self.store.write_tx(|tx| {
            tx.execute(
                "UPDATE connection_session
                 SET ended_at = ?2, end_reason = ?3, error_code = ?4
                 WHERE id = ?1 AND ended_at IS NULL",
                params![session_id, now, reason.as_str(), error_code],
            )?;
            Ok(())
        })
    }

    pub fn close_open_sessions(&self, reason: EndReason) -> Result<usize, AppError> {
        let now = self.clock.now_ms();
        self.store.write_tx(|tx| {
            let count = tx.execute(
                "UPDATE connection_session
                 SET ended_at = ?1, end_reason = ?2
                 WHERE ended_at IS NULL",
                params![now, reason.as_str()],
            )?;
            Ok(count)
        })
    }

    pub fn list_all(&self) -> Result<Vec<ConnectionSession>, AppError> {
        self.store.read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, profile_id, mode, started_at, verified_at, ended_at,
                        end_reason, error_code, exit_ip, spec_hash
                 FROM connection_session
                 ORDER BY started_at ASC",
            )?;
            let iter = stmt.query_map([], map_row)?;
            let mut out = Vec::new();
            for row in iter {
                out.push(row?);
            }
            Ok(out)
        })
    }
}

fn map_row(row: &Row<'_>) -> rusqlite::Result<ConnectionSession> {
    let mode_s: String = row.get(2)?;
    let mode = match mode_s.as_str() {
        "tun" => ConnectionMode::Tun,
        "proxy" => ConnectionMode::Proxy,
        _ => {
            return Err(rusqlite::Error::InvalidColumnType(
                2,
                "mode".into(),
                rusqlite::types::Type::Text,
            ))
        }
    };
    let end_reason_opt: Option<String> = row.get(6)?;
    let end_reason = match end_reason_opt {
        Some(s) => Some(EndReason::from_db_str(&s).map_err(|_| {
            rusqlite::Error::InvalidColumnType(6, "end_reason".into(), rusqlite::types::Type::Text)
        })?),
        None => None,
    };

    Ok(ConnectionSession {
        id: row.get(0)?,
        profile_id: row.get(1)?,
        mode,
        started_at: row.get(3)?,
        verified_at: row.get(4)?,
        ended_at: row.get(5)?,
        end_reason,
        error_code: row.get(7)?,
        exit_ip: row.get(8)?,
        spec_hash: row.get(9)?,
    })
}
