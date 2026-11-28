use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use regex::{Captures, Regex};
use tracing_subscriber::fmt::MakeWriter;

use crate::error::AppError;
use crate::paths::ensure_dir_0700;

pub const LOG_FILE_NAME: &str = "vpnconnect.log";
pub const MAX_LOG_FILE_BYTES: u64 = 1024 * 1024;
pub const MAX_LOG_FILES: usize = 5;

static SECRETS: OnceLock<RwLock<BTreeSet<String>>> = OnceLock::new();
static UUID_RE: OnceLock<Regex> = OnceLock::new();
static IPV4_RE: OnceLock<Regex> = OnceLock::new();
static IPV6_CANDIDATE_RE: OnceLock<Regex> = OnceLock::new();
static BASE64_RE: OnceLock<Regex> = OnceLock::new();

fn secrets_store() -> &'static RwLock<BTreeSet<String>> {
    SECRETS.get_or_init(|| RwLock::new(BTreeSet::new()))
}

pub fn register_secret(secret: &str) {
    if secret.is_empty() {
        return;
    }
    if let Ok(mut guard) = secrets_store().write() {
        guard.insert(secret.to_string());
    }
}

pub fn redact(input: &str) -> String {
    let mut out = input.to_string();

    if let Ok(guard) = secrets_store().read() {
        if !guard.is_empty() {
            let mut secrets: Vec<&String> = guard.iter().collect();
            secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
            for secret in secrets {
                if out.contains(secret.as_str()) {
                    out = out.replace(secret.as_str(), "[REDACTED_SECRET]");
                }
            }
        }
    }

    let uuid_re = UUID_RE.get_or_init(|| {
        Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
            .expect("valid UUID regex")
    });
    out = uuid_re.replace_all(&out, "[REDACTED_UUID]").into_owned();

    let ipv4_re = IPV4_RE.get_or_init(|| {
        Regex::new(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
        )
        .expect("valid IPv4 regex")
    });
    out = ipv4_re.replace_all(&out, "[REDACTED_IP]").into_owned();

    // Match candidate colon-hex sequences and validate via std::net::Ipv6Addr.
    let ipv6_re = IPV6_CANDIDATE_RE.get_or_init(|| {
        Regex::new(r"(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:\.\d{1,3}){0,3}")
            .expect("valid IPv6 candidate regex")
    });
    out = ipv6_re
        .replace_all(&out, |caps: &Captures<'_>| {
            let candidate = &caps[0];
            if candidate.parse::<Ipv6Addr>().is_ok() {
                "[REDACTED_IP]".to_string()
            } else {
                candidate.to_string()
            }
        })
        .into_owned();

    let base64_re = BASE64_RE.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9+/_-]{20,}={0,2}").expect("valid base64 token regex")
    });
    out = base64_re.replace_all(&out, "[REDACTED_TOKEN]").into_owned();

    out
}

struct RotatingFileState {
    dir: PathBuf,
    file: File,
    current_size: u64,
}

#[derive(Clone)]
pub struct RotatingFileWriter {
    inner: Arc<Mutex<RotatingFileState>>,
}

impl RotatingFileWriter {
    pub fn new(state_dir: &Path) -> Result<Self, AppError> {
        ensure_dir_0700(state_dir)?;
        let log_path = state_dir.join(LOG_FILE_NAME);
        let file = open_log_file_0600(&log_path)?;
        let current_size = file.metadata()?.len();
        Ok(Self {
            inner: Arc::new(Mutex::new(RotatingFileState {
                dir: state_dir.to_path_buf(),
                file,
                current_size,
            })),
        })
    }

    pub fn log_path(state_dir: &Path) -> PathBuf {
        state_dir.join(LOG_FILE_NAME)
    }

    fn rotate_locked(state: &mut RotatingFileState) -> io::Result<()> {
        state.file.flush()?;
        for idx in (1..MAX_LOG_FILES).rev() {
            let src = if idx == 1 {
                state.dir.join(LOG_FILE_NAME)
            } else {
                state.dir.join(format!("{LOG_FILE_NAME}.{}", idx - 1))
            };
            let dst = state.dir.join(format!("{LOG_FILE_NAME}.{idx}"));
            if src.exists() {
                fs::rename(&src, &dst)?;
            }
        }
        let fresh_path = state.dir.join(LOG_FILE_NAME);
        state.file = open_log_file_0600(&fresh_path)?;
        state.current_size = 0;
        Ok(())
    }

    fn write_redacted_line(&self, line: &str) -> io::Result<()> {
        let redacted = redact(line);
        let bytes = redacted.as_bytes();
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("log mutex poisoned"))?;
        if guard.current_size + bytes.len() as u64 > MAX_LOG_FILE_BYTES && guard.current_size > 0 {
            Self::rotate_locked(&mut guard)?;
        }
        guard.file.write_all(bytes)?;
        guard.file.flush()?;
        guard.current_size += bytes.len() as u64;
        Ok(())
    }
}

fn open_log_file_0600(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new().create(true).append(true).open(path)
    }
}

pub struct RedactingLineWriter {
    target: RotatingFileWriter,
    buf: Vec<u8>,
}

impl Write for RedactingLineWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(buf);
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = self.buf.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&line_bytes);
            self.target.write_redacted_line(&line)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let line_bytes = std::mem::take(&mut self.buf);
            let line = String::from_utf8_lossy(&line_bytes);
            self.target.write_redacted_line(&line)?;
        }
        Ok(())
    }
}

impl Drop for RedactingLineWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

#[derive(Clone)]
pub struct RedactingMakeWriter {
    target: RotatingFileWriter,
}

impl RedactingMakeWriter {
    pub fn new(target: RotatingFileWriter) -> Self {
        Self { target }
    }
}

impl<'a> MakeWriter<'a> for RedactingMakeWriter {
    type Writer = RedactingLineWriter;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingLineWriter {
            target: self.target.clone(),
            buf: Vec::new(),
        }
    }
}

pub fn build_redacting_subscriber(
    state_dir: &Path,
) -> Result<impl tracing::Subscriber + Send + Sync, AppError> {
    let writer = RotatingFileWriter::new(state_dir)?;
    let make_writer = RedactingMakeWriter::new(writer);
    Ok(tracing_subscriber::fmt()
        .with_writer(make_writer)
        .with_ansi(false)
        .finish())
}

pub fn init_logging(state_dir: &Path) -> Result<(), AppError> {
    let subscriber = build_redacting_subscriber(state_dir)?;
    let _ = tracing::subscriber::set_global_default(subscriber);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_masks_uuid_ipv4_ipv6_base64_and_secret() {
        register_secret("super-secret-password-99");
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let ipv4 = "203.0.113.42";
        let ipv6 = "2001:db8::1";
        let token = "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="; // note space splits; test contiguous 20+ char token
        let b64 = "QWxhZGRpbjpvcGVuc2VzYW1lMTIz";
        let secret = "super-secret-password-99";
        let _ = token;

        let line = format!("connecting uuid={uuid} ip4={ipv4} ip6={ipv6} tok={b64} sec={secret}");
        let redacted = redact(&line);

        assert!(!redacted.contains(uuid), "UUID leaked: {redacted}");
        assert!(!redacted.contains(ipv4), "IPv4 leaked: {redacted}");
        assert!(!redacted.contains(ipv6), "IPv6 leaked: {redacted}");
        assert!(!redacted.contains(b64), "base64 leaked: {redacted}");
        assert!(!redacted.contains(secret), "secret leaked: {redacted}");
    }

    #[test]
    fn tracing_layer_redacts_log_file_and_sets_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let subscriber = build_redacting_subscriber(&state_dir).unwrap();

        let uuid = "123e4567-e89b-12d3-a456-426614174000";
        let ipv4 = "198.51.100.77";
        let ipv6 = "fe80::1ff:fe23:4567:890a";
        let secret = "my-top-secret-token-xyz";
        register_secret(secret);

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                uuid = uuid,
                ipv4 = ipv4,
                ipv6 = ipv6,
                secret = secret,
                "sensitive event"
            );
        });

        let log_path = RotatingFileWriter::log_path(&state_dir);
        let content = fs::read_to_string(&log_path).unwrap();
        assert!(content.contains("sensitive event"));
        assert!(!content.contains(uuid), "log leaked UUID: {content}");
        assert!(!content.contains(ipv4), "log leaked IPv4: {content}");
        assert!(!content.contains(ipv6), "log leaked IPv6: {content}");
        assert!(!content.contains(secret), "log leaked secret: {content}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
