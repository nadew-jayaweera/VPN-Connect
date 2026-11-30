use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame};
use reqwest::{Body, Client, Proxy};
use tokio::sync::mpsc;
use tokio::time::{Instant, MissedTickBehavior};

use crate::error::{AppError, ErrorCode};
use crate::nettest::{CancelToken, TestContext, TestProgress};
use crate::probe::validate_probe_url;
use crate::state::ConnectionState;
use crate::test_result::{TestKind, TestResult};

pub const DEFAULT_SPEED_STREAMS: usize = 4;
pub const DEFAULT_SPEED_WINDOW: Duration = Duration::from_secs(8);
pub const DEFAULT_SPEED_WARMUP: Duration = Duration::from_secs(1);
pub const DEFAULT_SPEED_HARD_LIMIT: Duration = Duration::from_secs(30);
pub const DEFAULT_PROGRESS_INTERVAL: Duration = Duration::from_millis(500);
pub const SPEED_CHUNK_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone)]
pub struct SpeedOptions {
    pub streams: usize,
    pub window: Duration,
    pub warmup: Duration,
    pub hard_limit: Duration,
    pub progress_interval: Duration,
    pub data_cap_bytes: u64,
    pub download_url: String,
    pub upload_url: String,
}

impl SpeedOptions {
    pub fn with_urls(download_url: String, upload_url: String, data_cap_mib: u64) -> Self {
        Self {
            streams: DEFAULT_SPEED_STREAMS,
            window: DEFAULT_SPEED_WINDOW,
            warmup: DEFAULT_SPEED_WARMUP,
            hard_limit: DEFAULT_SPEED_HARD_LIMIT,
            progress_interval: DEFAULT_PROGRESS_INTERVAL,
            data_cap_bytes: data_cap_mib * 1024 * 1024,
            download_url,
            upload_url,
        }
    }
}

pub fn compute_mbps(bytes_after_warmup: u64, measure_secs: f64) -> f64 {
    if measure_secs <= 0.0 {
        return 0.0;
    }
    (bytes_after_warmup as f64 * 8.0) / measure_secs / 1_000_000.0
}

pub async fn run_speed(
    ctx: &TestContext,
    mut cancel: CancelToken,
    opts: &SpeedOptions,
) -> Result<TestResult, AppError> {
    validate_probe_url(&opts.download_url)?;
    validate_probe_url(&opts.upload_url)?;

    let client = build_speed_client(ctx)?;
    let started_at = ctx.clock.now_ms();
    let hard_deadline = Instant::now() + opts.hard_limit;
    let total_bytes = Arc::new(AtomicU64::new(0));
    let mut status_rx = ctx.status_rx.clone();

    let (dl_mbps, dl_err) = run_direction(
        Direction::Download,
        &client,
        &opts.download_url,
        opts,
        &total_bytes,
        hard_deadline,
        &mut cancel,
        &mut status_rx,
        &ctx.progress_tx,
    )
    .await?;

    let (ul_mbps, ul_err) = if total_bytes.load(Ordering::Acquire) < opts.data_cap_bytes {
        run_direction(
            Direction::Upload,
            &client,
            &opts.upload_url,
            opts,
            &total_bytes,
            hard_deadline,
            &mut cancel,
            &mut status_rx,
            &ctx.progress_tx,
        )
        .await?
    } else {
        (None, Some(ErrorCode::SpeedTestFailed))
    };

    let finished_at = ctx.clock.now_ms();
    let bytes = total_bytes.load(Ordering::Acquire);
    let ok = dl_mbps.is_some() && ul_mbps.is_some();
    let error_code = if ok {
        None
    } else {
        dl_err.or(ul_err).map(|c| c.as_str().to_string())
    };

    Ok(TestResult {
        id: ctx.id_gen.next_id(),
        session_id: ctx.session_id.clone(),
        kind: TestKind::Speed,
        started_at,
        finished_at,
        through_tunnel: ctx.through_tunnel,
        ok,
        error_code,
        ping_median_ms: None,
        ping_min_ms: None,
        ping_max_ms: None,
        ping_loss_percent: None,
        download_mbps: dl_mbps,
        upload_mbps: ul_mbps,
        bytes_transferred: Some(i64::try_from(bytes).unwrap_or(i64::MAX)),
    })
}

#[derive(Clone, Copy)]
enum Direction {
    Download,
    Upload,
}

#[allow(clippy::too_many_arguments)]
async fn run_direction(
    dir: Direction,
    client: &Client,
    url: &str,
    opts: &SpeedOptions,
    total_bytes: &Arc<AtomicU64>,
    hard_deadline: Instant,
    cancel: &mut CancelToken,
    status_rx: &mut Option<tokio::sync::watch::Receiver<crate::conn::manager::ConnectionStatus>>,
    progress_tx: &tokio::sync::broadcast::Sender<TestProgress>,
) -> Result<(Option<f64>, Option<ErrorCode>), AppError> {
    if cancel.is_cancelled() {
        return Err(AppError::new(ErrorCode::Internal).with_param("reason", "cancelled"));
    }
    if let Some(rx) = status_rx.as_ref() {
        if rx.borrow().state != ConnectionState::Connected {
            return Err(AppError::new(ErrorCode::TestAbortedDisconnected));
        }
    }

    let dir_start = Instant::now();
    let window_end = (dir_start + opts.window).min(hard_deadline);
    let warmup_end = dir_start + opts.warmup;
    let counted_bytes = Arc::new(AtomicU64::new(0));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let cap_bytes = opts.data_cap_bytes;

    let (err_tx, mut err_rx) = mpsc::channel::<ErrorCode>(opts.streams);
    let mut handles = Vec::with_capacity(opts.streams);

    for _ in 0..opts.streams {
        let c = client.clone();
        let u = url.to_string();
        let tb = Arc::clone(total_bytes);
        let cb = Arc::clone(&counted_bytes);
        let sf = Arc::clone(&stop_flag);
        let etx = err_tx.clone();

        let h = tokio::spawn(async move {
            match dir {
                Direction::Download => {
                    download_worker(c, u, tb, cb, sf, cap_bytes, warmup_end, window_end, etx).await
                }
                Direction::Upload => {
                    upload_worker(c, u, tb, cb, sf, cap_bytes, warmup_end, window_end, etx).await
                }
            }
        });
        handles.push(h);
    }
    drop(err_tx);

    let mut progress_tick = tokio::time::interval(opts.progress_interval);
    progress_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut first_err: Option<ErrorCode> = None;

    let abort_all = |handles: Vec<tokio::task::JoinHandle<()>>| {
        stop_flag.store(true, Ordering::Release);
        for h in handles {
            h.abort();
        }
    };

    loop {
        if Instant::now() >= hard_deadline {
            abort_all(handles);
            return Err(AppError::new(ErrorCode::TestTimeout));
        }
        if Instant::now() >= window_end || total_bytes.load(Ordering::Acquire) >= cap_bytes {
            break;
        }
        if handles.iter().all(|h| h.is_finished()) {
            break;
        }

        if let Some(rx) = status_rx.as_mut() {
            tokio::select! {
                _ = tokio::time::sleep_until(window_end) => break,
                _ = progress_tick.tick() => {
                    let _ = progress_tx.send(TestProgress {
                        kind: TestKind::Speed,
                        completed: dir_start.elapsed().as_millis() as u32,
                        total: opts.window.as_millis() as u32,
                        last_sample_ms: None,
                    });
                }
                maybe_err = err_rx.recv() => {
                    if let Some(code) = maybe_err {
                        if first_err.is_none() {
                            first_err = Some(code);
                        }
                    } else {
                        break;
                    }
                }
                _ = cancel.cancelled() => {
                    abort_all(handles);
                    return Err(AppError::new(ErrorCode::Internal).with_param("reason", "cancelled"));
                }
                changed = rx.changed() => {
                    if changed.is_err() || rx.borrow().state != ConnectionState::Connected {
                        abort_all(handles);
                        return Err(AppError::new(ErrorCode::TestAbortedDisconnected));
                    }
                }
            }
        } else {
            tokio::select! {
                _ = tokio::time::sleep_until(window_end) => break,
                _ = progress_tick.tick() => {
                    let _ = progress_tx.send(TestProgress {
                        kind: TestKind::Speed,
                        completed: dir_start.elapsed().as_millis() as u32,
                        total: opts.window.as_millis() as u32,
                        last_sample_ms: None,
                    });
                }
                maybe_err = err_rx.recv() => {
                    if let Some(code) = maybe_err {
                        if first_err.is_none() {
                            first_err = Some(code);
                        }
                    } else {
                        break;
                    }
                }
                _ = cancel.cancelled() => {
                    abort_all(handles);
                    return Err(AppError::new(ErrorCode::Internal).with_param("reason", "cancelled"));
                }
            }
        }
    }

    abort_all(handles);
    while let Ok(code) = err_rx.try_recv() {
        if first_err.is_none() {
            first_err = Some(code);
        }
    }

    let counted = counted_bytes.load(Ordering::Acquire);
    if counted == 0 {
        return Ok((None, Some(first_err.unwrap_or(ErrorCode::SpeedTestFailed))));
    }

    let elapsed = dir_start.elapsed().min(opts.window);
    let measure_dur = elapsed.saturating_sub(opts.warmup);
    let mbps = compute_mbps(counted, measure_dur.as_secs_f64());
    Ok((Some(mbps), None))
}

#[allow(clippy::too_many_arguments)]
async fn download_worker(
    client: Client,
    url: String,
    total_bytes: Arc<AtomicU64>,
    counted_bytes: Arc<AtomicU64>,
    stop_flag: Arc<AtomicBool>,
    cap_bytes: u64,
    warmup_end: Instant,
    window_end: Instant,
    err_tx: mpsc::Sender<ErrorCode>,
) {
    while !stop_flag.load(Ordering::Acquire)
        && Instant::now() < window_end
        && total_bytes.load(Ordering::Acquire) < cap_bytes
    {
        let mut resp = match client.get(&url).send().await {
            Ok(r) => r,
            Err(_) => {
                let _ = err_tx.send(ErrorCode::SpeedEndpointUnreachable).await;
                return;
            }
        };
        if resp.status().as_u16() >= 400 {
            let _ = err_tx.send(ErrorCode::SpeedEndpointUnreachable).await;
            return;
        }

        while !stop_flag.load(Ordering::Acquire) && Instant::now() < window_end {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    let len = chunk.len() as u64;
                    let mut cur = total_bytes.load(Ordering::Acquire);
                    loop {
                        if cur >= cap_bytes {
                            stop_flag.store(true, Ordering::Release);
                            return;
                        }
                        match total_bytes.compare_exchange_weak(
                            cur,
                            cur + len,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(prev) => {
                                if Instant::now() >= warmup_end {
                                    counted_bytes.fetch_add(len, Ordering::AcqRel);
                                }
                                if prev + len >= cap_bytes {
                                    stop_flag.store(true, Ordering::Release);
                                    return;
                                }
                                break;
                            }
                            Err(actual) => cur = actual,
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    let _ = err_tx.send(ErrorCode::SpeedTestFailed).await;
                    return;
                }
            }
        }
    }
}

struct UploadBody {
    chunk: Bytes,
    total_bytes: Arc<AtomicU64>,
    counted_bytes: Arc<AtomicU64>,
    stop_flag: Arc<AtomicBool>,
    cap_bytes: u64,
    warmup_end: Instant,
    window_end: Instant,
}

impl HttpBody for UploadBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.stop_flag.load(Ordering::Acquire)
            || Instant::now() >= self.window_end
            || self.total_bytes.load(Ordering::Acquire) >= self.cap_bytes
        {
            return Poll::Ready(None);
        }
        let len = self.chunk.len() as u64;
        let mut cur = self.total_bytes.load(Ordering::Acquire);
        loop {
            if cur >= self.cap_bytes {
                self.stop_flag.store(true, Ordering::Release);
                return Poll::Ready(None);
            }
            match self.total_bytes.compare_exchange_weak(
                cur,
                cur + len,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(prev) => {
                    if Instant::now() >= self.warmup_end {
                        self.counted_bytes.fetch_add(len, Ordering::AcqRel);
                    }
                    if prev + len >= self.cap_bytes {
                        self.stop_flag.store(true, Ordering::Release);
                    }
                    return Poll::Ready(Some(Ok(Frame::data(self.chunk.clone()))));
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn upload_worker(
    client: Client,
    url: String,
    total_bytes: Arc<AtomicU64>,
    counted_bytes: Arc<AtomicU64>,
    stop_flag: Arc<AtomicBool>,
    cap_bytes: u64,
    warmup_end: Instant,
    window_end: Instant,
    err_tx: mpsc::Sender<ErrorCode>,
) {
    let chunk = Bytes::from(vec![0u8; SPEED_CHUNK_BYTES]);
    while !stop_flag.load(Ordering::Acquire)
        && Instant::now() < window_end
        && total_bytes.load(Ordering::Acquire) < cap_bytes
    {
        let body = UploadBody {
            chunk: chunk.clone(),
            total_bytes: Arc::clone(&total_bytes),
            counted_bytes: Arc::clone(&counted_bytes),
            stop_flag: Arc::clone(&stop_flag),
            cap_bytes,
            warmup_end,
            window_end,
        };

        match client.post(&url).body(Body::wrap(body)).send().await {
            Ok(resp) if resp.status().as_u16() >= 400 => {
                let _ = err_tx.send(ErrorCode::SpeedEndpointUnreachable).await;
                return;
            }
            Ok(_) => {}
            Err(_) => {
                if !stop_flag.load(Ordering::Acquire) {
                    let _ = err_tx.send(ErrorCode::SpeedEndpointUnreachable).await;
                }
                return;
            }
        }
    }
}

fn build_speed_client(ctx: &TestContext) -> Result<Client, AppError> {
    let builder = Client::builder().user_agent(format!("vpnconnect/{}", crate::VERSION));
    let builder = if ctx.through_tunnel {
        let (port, user, pass) = ctx
            .probe_creds
            .as_ref()
            .ok_or_else(|| AppError::new(ErrorCode::NotConnected))?;
        let proxy = Proxy::all(format!("socks5h://127.0.0.1:{port}"))
            .map_err(|e| AppError::new(ErrorCode::SpeedTestFailed).with_source(e))?
            .basic_auth(user, pass);
        builder.proxy(proxy)
    } else {
        builder.no_proxy()
    };
    builder
        .build()
        .map_err(|e| AppError::new(ErrorCode::SpeedTestFailed).with_source(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mbps_formula_exact_numbers() {
        // 7 seconds after 1 s warm-up, 70_000_000 bytes = 560_000_000 bits -> 80.0 Mbps
        let mbps = compute_mbps(70_000_000, 7.0);
        assert!((mbps - 80.0).abs() < 1e-9, "mbps={mbps}");

        // 1_250_000 bytes in 1.0 s = 10.0 Mbps
        let mbps2 = compute_mbps(1_250_000, 1.0);
        assert!((mbps2 - 10.0).abs() < 1e-9, "mbps2={mbps2}");
    }
}
