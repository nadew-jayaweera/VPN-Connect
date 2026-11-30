use std::time::Duration;

use crate::error::{AppError, ErrorCode};
use crate::nettest::{CancelToken, TestContext, TestProgress};
use crate::probe::ProbeClient;
use crate::state::ConnectionState;
use crate::test_result::{TestKind, TestResult};

pub const PING_SAMPLES: usize = 5;
pub const DEFAULT_PING_INTERVAL: Duration = Duration::from_millis(500);
pub const DEFAULT_PING_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
pub struct PingOptions {
    pub sample_delay: Duration,
    pub sample_timeout: Duration,
}

impl Default for PingOptions {
    fn default() -> Self {
        Self {
            sample_delay: DEFAULT_PING_INTERVAL,
            sample_timeout: DEFAULT_PING_TIMEOUT,
        }
    }
}

pub async fn run_ping(
    ctx: &TestContext,
    mut cancel: CancelToken,
    opts: &PingOptions,
) -> Result<TestResult, AppError> {
    let started_at = ctx.clock.now_ms();
    let client = if ctx.through_tunnel {
        let (port, user, pass) = ctx
            .probe_creds
            .as_ref()
            .ok_or_else(|| AppError::new(ErrorCode::NotConnected))?;
        ProbeClient::via_socks(*port, user, pass)?
    } else {
        ProbeClient::direct()?
    };

    let mut status_rx = ctx.status_rx.clone();

    // Warm-up request (discarded).
    let _ = run_cancellable_head(
        &client,
        &ctx.probe_url,
        opts.sample_timeout,
        &mut cancel,
        &mut status_rx,
    )
    .await?;

    let mut samples_ms: Vec<f64> = Vec::with_capacity(PING_SAMPLES);
    let mut failures: usize = 0;

    for idx in 0..PING_SAMPLES {
        if idx > 0 && !opts.sample_delay.is_zero() {
            wait_cancellable(opts.sample_delay, &mut cancel, &mut status_rx).await?;
        }

        let res = run_cancellable_head(
            &client,
            &ctx.probe_url,
            opts.sample_timeout,
            &mut cancel,
            &mut status_rx,
        )
        .await?;

        let last_sample_ms = match res {
            Ok(ms) => {
                samples_ms.push(ms);
                Some(ms)
            }
            Err(()) => {
                failures += 1;
                None
            }
        };

        let _ = ctx.progress_tx.send(TestProgress {
            kind: TestKind::Ping,
            completed: (idx + 1) as u32,
            total: PING_SAMPLES as u32,
            last_sample_ms,
        });
    }

    let finished_at = ctx.clock.now_ms();
    let loss_percent = (failures as f64) / (PING_SAMPLES as f64) * 100.0;

    if samples_ms.is_empty() {
        return Ok(TestResult {
            id: ctx.id_gen.next_id(),
            session_id: ctx.session_id.clone(),
            kind: TestKind::Ping,
            started_at,
            finished_at,
            through_tunnel: ctx.through_tunnel,
            ok: false,
            error_code: Some(ErrorCode::PingFailed.as_str().to_string()),
            ping_median_ms: None,
            ping_min_ms: None,
            ping_max_ms: None,
            ping_loss_percent: Some(loss_percent),
            download_mbps: None,
            upload_mbps: None,
            bytes_transferred: None,
        });
    }

    samples_ms.sort_by(f64::total_cmp);
    let min_ms = samples_ms[0];
    let max_ms = samples_ms[samples_ms.len() - 1];
    let median_ms = if samples_ms.len() % 2 == 1 {
        samples_ms[samples_ms.len() / 2]
    } else {
        let mid = samples_ms.len() / 2;
        (samples_ms[mid - 1] + samples_ms[mid]) / 2.0
    };

    Ok(TestResult {
        id: ctx.id_gen.next_id(),
        session_id: ctx.session_id.clone(),
        kind: TestKind::Ping,
        started_at,
        finished_at,
        through_tunnel: ctx.through_tunnel,
        ok: true,
        error_code: None,
        ping_median_ms: Some(median_ms),
        ping_min_ms: Some(min_ms),
        ping_max_ms: Some(max_ms),
        ping_loss_percent: Some(loss_percent),
        download_mbps: None,
        upload_mbps: None,
        bytes_transferred: None,
    })
}

async fn run_cancellable_head(
    client: &ProbeClient,
    url: &str,
    timeout: Duration,
    cancel: &mut CancelToken,
    status_rx: &mut Option<tokio::sync::watch::Receiver<crate::conn::manager::ConnectionStatus>>,
) -> Result<Result<f64, ()>, AppError> {
    if cancel.is_cancelled() {
        return Err(AppError::new(ErrorCode::Internal).with_param("reason", "cancelled"));
    }
    if let Some(rx) = status_rx.as_ref() {
        if rx.borrow().state != ConnectionState::Connected {
            return Err(AppError::new(ErrorCode::TestAbortedDisconnected));
        }
    }

    let fut = client.head_timed(url, timeout);
    tokio::pin!(fut);

    loop {
        if let Some(rx) = status_rx.as_mut() {
            tokio::select! {
                res = &mut fut => return Ok(res.map_err(|_| ())),
                _ = cancel.cancelled() => {
                    return Err(AppError::new(ErrorCode::Internal).with_param("reason", "cancelled"));
                }
                changed = rx.changed() => {
                    if changed.is_err() || rx.borrow().state != ConnectionState::Connected {
                        return Err(AppError::new(ErrorCode::TestAbortedDisconnected));
                    }
                }
            }
        } else {
            tokio::select! {
                res = &mut fut => return Ok(res.map_err(|_| ())),
                _ = cancel.cancelled() => {
                    return Err(AppError::new(ErrorCode::Internal).with_param("reason", "cancelled"));
                }
            }
        }
    }
}

async fn wait_cancellable(
    dur: Duration,
    cancel: &mut CancelToken,
    status_rx: &mut Option<tokio::sync::watch::Receiver<crate::conn::manager::ConnectionStatus>>,
) -> Result<(), AppError> {
    let sleep = tokio::time::sleep(dur);
    tokio::pin!(sleep);

    loop {
        if let Some(rx) = status_rx.as_mut() {
            tokio::select! {
                _ = &mut sleep => return Ok(()),
                _ = cancel.cancelled() => {
                    return Err(AppError::new(ErrorCode::Internal).with_param("reason", "cancelled"));
                }
                changed = rx.changed() => {
                    if changed.is_err() || rx.borrow().state != ConnectionState::Connected {
                        return Err(AppError::new(ErrorCode::TestAbortedDisconnected));
                    }
                }
            }
        } else {
            tokio::select! {
                _ = &mut sleep => return Ok(()),
                _ = cancel.cancelled() => {
                    return Err(AppError::new(ErrorCode::Internal).with_param("reason", "cancelled"));
                }
            }
        }
    }
}
