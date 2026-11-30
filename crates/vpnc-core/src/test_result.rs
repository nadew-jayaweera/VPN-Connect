use rusqlite::{params, Row};
use serde::{Deserialize, Serialize};

use crate::error::{AppError, ErrorCode};
use crate::store::Store;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestKind {
    Ping,
    Speed,
}

impl TestKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            TestKind::Ping => "ping",
            TestKind::Speed => "speed",
        }
    }

    pub fn from_db_str(s: &str) -> Result<Self, AppError> {
        match s {
            "ping" => Ok(TestKind::Ping),
            "speed" => Ok(TestKind::Speed),
            _ => Err(AppError::new(ErrorCode::StorageError)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestResult {
    pub id: String,
    pub session_id: Option<String>,
    pub kind: TestKind,
    pub started_at: i64,
    pub finished_at: i64,
    pub through_tunnel: bool,
    pub ok: bool,
    pub error_code: Option<String>,
    pub ping_median_ms: Option<f64>,
    pub ping_min_ms: Option<f64>,
    pub ping_max_ms: Option<f64>,
    pub ping_loss_percent: Option<f64>,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub bytes_transferred: Option<i64>,
}

pub struct TestResultRepo<'a> {
    store: &'a Store,
}

impl<'a> TestResultRepo<'a> {
    pub fn new(store: &'a Store) -> Self {
        Self { store }
    }

    pub fn insert(&self, r: &TestResult) -> Result<(), AppError> {
        self.store.write_tx(|tx| {
            tx.execute(
                "INSERT INTO test_result (
                    id, session_id, kind, started_at, finished_at, through_tunnel, ok,
                    error_code, ping_median_ms, ping_min_ms, ping_max_ms, ping_loss_percent,
                    download_mbps, upload_mbps, bytes_transferred
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    &r.id,
                    &r.session_id,
                    r.kind.as_str(),
                    r.started_at,
                    r.finished_at,
                    i64::from(r.through_tunnel),
                    i64::from(r.ok),
                    &r.error_code,
                    r.ping_median_ms,
                    r.ping_min_ms,
                    r.ping_max_ms,
                    r.ping_loss_percent,
                    r.download_mbps,
                    r.upload_mbps,
                    r.bytes_transferred,
                ],
            )?;
            Ok(())
        })
    }

    pub fn list(&self, limit: usize) -> Result<Vec<TestResult>, AppError> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        self.store.read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, kind, started_at, finished_at, through_tunnel, ok,
                        error_code, ping_median_ms, ping_min_ms, ping_max_ms, ping_loss_percent,
                        download_mbps, upload_mbps, bytes_transferred
                 FROM test_result
                 ORDER BY started_at DESC
                 LIMIT ?1",
            )?;
            let iter = stmt.query_map(params![limit_i64], map_row)?;
            let mut out = Vec::new();
            for row in iter {
                out.push(row?);
            }
            Ok(out)
        })
    }

    pub fn list_for_session(&self, session_id: &str) -> Result<Vec<TestResult>, AppError> {
        self.store.read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, kind, started_at, finished_at, through_tunnel, ok,
                        error_code, ping_median_ms, ping_min_ms, ping_max_ms, ping_loss_percent,
                        download_mbps, upload_mbps, bytes_transferred
                 FROM test_result
                 WHERE session_id = ?1
                 ORDER BY started_at ASC",
            )?;
            let iter = stmt.query_map(params![session_id], map_row)?;
            let mut out = Vec::new();
            for row in iter {
                out.push(row?);
            }
            Ok(out)
        })
    }
}

fn map_row(row: &Row<'_>) -> rusqlite::Result<TestResult> {
    let kind_s: String = row.get(2)?;
    let kind = TestKind::from_db_str(&kind_s).map_err(|_| {
        rusqlite::Error::InvalidColumnType(2, "kind".into(), rusqlite::types::Type::Text)
    })?;
    let through_tunnel: i64 = row.get(5)?;
    let ok: i64 = row.get(6)?;

    Ok(TestResult {
        id: row.get(0)?,
        session_id: row.get(1)?,
        kind,
        started_at: row.get(3)?,
        finished_at: row.get(4)?,
        through_tunnel: through_tunnel != 0,
        ok: ok != 0,
        error_code: row.get(7)?,
        ping_median_ms: row.get(8)?,
        ping_min_ms: row.get(9)?,
        ping_max_ms: row.get(10)?,
        ping_loss_percent: row.get(11)?,
        download_mbps: row.get(12)?,
        upload_mbps: row.get(13)?,
        bytes_transferred: row.get(14)?,
    })
}
