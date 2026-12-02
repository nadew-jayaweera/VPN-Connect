use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

use crate::error::{AppError, ErrorCode};
use crate::profile::ProfileSpec;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const DEFAULT_SOCKET_DIR: &str = "/run/vpnconnect";
pub const DEFAULT_SOCKET_PATH: &str = "/run/vpnconnect/helper.sock";
pub const DEFAULT_ALLOWED_USERS_PATH: &str = "/etc/vpnconnect/allowed_users";
pub const DEFAULT_HELPER_CONFIG_PATH: &str = "/etc/vpnconnect/helper.toml";
pub const HELPER_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
pub const HELPER_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Deserialize)]
pub struct HelperWireHeader {
    pub protocol_version: u32,
    #[serde(default)]
    pub request_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HelperWireRequest {
    pub protocol_version: u32,
    #[serde(default)]
    pub request_id: String,
    #[serde(flatten)]
    pub request: HelperRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum HelperRequest {
    Hello,
    Status,
    Connect {
        spec: Box<ProfileSpec>,
        #[serde(default)]
        probe_port: u16,
        #[serde(default)]
        probe_username: String,
        #[serde(default)]
        probe_password: String,
        #[serde(default)]
        session_id: String,
        #[serde(default)]
        tun_name: Option<String>,
    },
    Disconnect,
    Repair,
    Subscribe,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HelperTunnelState {
    Idle,
    Starting,
    Running,
    Stopping,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HelperResponse {
    Hello {
        protocol_version: u32,
        helper_version: String,
        engine_version: String,
    },
    Status {
        state: HelperTunnelState,
        profile_id: Option<String>,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        owner_uid: Option<u32>,
        #[serde(default)]
        probe_port: Option<u16>,
        since: Option<i64>,
        tun_name: Option<String>,
    },
    Ok,
    Connected {
        tun_name: String,
        probe_port: u16,
    },
    Error {
        code: ErrorCode,
        #[serde(default)]
        params: BTreeMap<String, String>,
        #[serde(default)]
        retryable: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum HelperEvent {
    StateChanged {
        state: HelperTunnelState,
        error_code: Option<ErrorCode>,
    },
    EngineExited {
        exit_code: Option<i32>,
    },
}

pub fn encode_frame_bytes(payload: &[u8]) -> Result<Vec<u8>, AppError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "frame")
            .with_param("reason", "frame exceeds maximum size"));
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), AppError> {
    let framed = encode_frame_bytes(payload)?;
    writer.write_all(&framed).await.map_err(|e| {
        AppError::new(ErrorCode::HelperUnreachable)
            .with_param("reason", "write failed")
            .with_source(e)
    })?;
    writer.flush().await.map_err(|e| {
        AppError::new(ErrorCode::HelperUnreachable)
            .with_param("reason", "flush failed")
            .with_source(e)
    })?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, AppError> {
    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr).await.map_err(|e| {
        AppError::new(ErrorCode::HelperUnreachable)
            .with_param("reason", "truncated or closed frame header")
            .with_source(e)
    })?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "frame")
            .with_param("reason", "frame exceeds maximum size"));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await.map_err(|e| {
        AppError::new(ErrorCode::HelperUnreachable)
            .with_param("reason", "truncated frame payload")
            .with_source(e)
    })?;
    Ok(buf)
}

pub fn write_frame_sync<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), AppError> {
    let framed = encode_frame_bytes(payload)?;
    writer.write_all(&framed).map_err(|e| {
        AppError::new(ErrorCode::HelperUnreachable)
            .with_param("reason", "write failed")
            .with_source(e)
    })?;
    writer.flush().map_err(|e| {
        AppError::new(ErrorCode::HelperUnreachable)
            .with_param("reason", "flush failed")
            .with_source(e)
    })?;
    Ok(())
}

pub fn read_frame_sync<R: Read>(reader: &mut R) -> Result<Vec<u8>, AppError> {
    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr).map_err(|e| {
        AppError::new(ErrorCode::HelperUnreachable)
            .with_param("reason", "truncated or closed frame header")
            .with_source(e)
    })?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "frame")
            .with_param("reason", "frame exceeds maximum size"));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).map_err(|e| {
        AppError::new(ErrorCode::HelperUnreachable)
            .with_param("reason", "truncated frame payload")
            .with_source(e)
    })?;
    Ok(buf)
}

#[derive(Debug, Clone)]
pub struct HelperClient {
    socket_path: PathBuf,
    connect_timeout: Duration,
    request_timeout: Duration,
}

impl HelperClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            connect_timeout: HELPER_CONNECT_TIMEOUT,
            request_timeout: HELPER_REQUEST_TIMEOUT,
        }
    }

    pub fn default_system() -> Self {
        Self::new(PathBuf::from(DEFAULT_SOCKET_PATH))
    }

    pub fn with_timeouts(mut self, connect_timeout: Duration, request_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub async fn request(&self, req: &HelperRequest) -> Result<HelperResponse, AppError> {
        let wire = HelperWireRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: Uuid::new_v4().to_string(),
            request: req.clone(),
        };
        let bytes = serde_json::to_vec(&wire).map_err(|e| {
            AppError::new(ErrorCode::Internal)
                .with_param("reason", "failed to serialize helper request")
                .with_source(e)
        })?;
        self.send_raw(&bytes).await
    }

    pub async fn send_raw(&self, json_payload: &[u8]) -> Result<HelperResponse, AppError> {
        #[cfg(not(unix))]
        {
            let _ = json_payload;
            return Err(AppError::new(ErrorCode::EnvUnsupported)
                .with_param("reason", "unix sockets are only supported on unix"));
        }

        #[cfg(unix)]
        {
            if !self.socket_path.exists() {
                return Err(AppError::new(ErrorCode::HelperNotInstalled));
            }

            let stream = tokio::time::timeout(
                self.connect_timeout,
                tokio::net::UnixStream::connect(&self.socket_path),
            )
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::HelperUnreachable)
                    .with_param("reason", "helper connect timeout")
            })?
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    AppError::new(ErrorCode::HelperNotInstalled).with_source(e)
                } else {
                    AppError::new(ErrorCode::HelperUnreachable)
                        .with_param("reason", "helper connect failed")
                        .with_source(e)
                }
            })?;

            let mut stream = stream;
            let resp_bytes = tokio::time::timeout(self.request_timeout, async {
                write_frame(&mut stream, json_payload).await?;
                read_frame(&mut stream).await
            })
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::HelperUnreachable)
                    .with_param("reason", "helper request timeout")
            })??;

            let resp: HelperResponse = serde_json::from_slice(&resp_bytes).map_err(|e| {
                AppError::new(ErrorCode::HelperUnreachable)
                    .with_param("reason", "invalid helper response json")
                    .with_source(e)
            })?;

            match resp {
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
                other => Ok(other),
            }
        }
    }

    pub async fn hello(&self) -> Result<HelperResponse, AppError> {
        self.request(&HelperRequest::Hello).await
    }

    pub async fn status(&self) -> Result<HelperResponse, AppError> {
        self.request(&HelperRequest::Status).await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperStatus {
    NotInstalled,
    Installed,
    Unreachable,
    Unauthorized,
}

pub async fn helper_status(client: &HelperClient) -> HelperStatus {
    match client.hello().await {
        Ok(_) => HelperStatus::Installed,
        Err(e) if e.code == ErrorCode::HelperNotInstalled => HelperStatus::NotInstalled,
        Err(e) if e.code == ErrorCode::HelperUnauthorized => HelperStatus::Unauthorized,
        Err(_) => HelperStatus::Unreachable,
    }
}

pub async fn helper_status_default() -> HelperStatus {
    helper_status(&HelperClient::default_system()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn framing_rejects_oversize_and_handles_truncated() {
        let big = vec![b'a'; MAX_FRAME_BYTES + 1];
        let mut sink = Vec::new();
        let err = write_frame(&mut sink, &big).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);

        // Oversize header on read
        let mut bad_hdr = ((MAX_FRAME_BYTES + 1) as u32).to_be_bytes().to_vec();
        bad_hdr.extend_from_slice(b"abc");
        let mut cursor = std::io::Cursor::new(bad_hdr);
        let err = read_frame(&mut cursor).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);

        // Truncated header
        let mut short_hdr = std::io::Cursor::new(vec![0, 0, 0]);
        let err = read_frame(&mut short_hdr).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::HelperUnreachable);

        // Truncated payload
        let mut trunc_payload = 10u32.to_be_bytes().to_vec();
        trunc_payload.extend_from_slice(b"123");
        let mut cursor = std::io::Cursor::new(trunc_payload);
        let err = read_frame(&mut cursor).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::HelperUnreachable);
    }

    #[test]
    fn unknown_fields_ignored_in_request_and_response() {
        let req_json = br#"{
            "protocol_version": 1,
            "request_id": "req-1",
            "command": "hello",
            "engine_path": "/tmp/evil",
            "args": ["--shell"]
        }"#;
        let parsed: HelperWireRequest = serde_json::from_slice(req_json).unwrap();
        assert_eq!(parsed.protocol_version, 1);
        assert_eq!(parsed.request, HelperRequest::Hello);

        let resp_json = br#"{
            "status": "hello",
            "protocol_version": 1,
            "helper_version": "0.1.0",
            "engine_version": "1.14.6",
            "extra_future_field": 42
        }"#;
        let parsed_resp: HelperResponse = serde_json::from_slice(resp_json).unwrap();
        assert_eq!(
            parsed_resp,
            HelperResponse::Hello {
                protocol_version: 1,
                helper_version: "0.1.0".to_string(),
                engine_version: "1.14.6".to_string(),
            }
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn client_timeout_returns_helper_unreachable() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("helper.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();

        // Accept and hold open without replying
        let _server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let client = HelperClient::new(sock)
            .with_timeouts(Duration::from_millis(100), Duration::from_millis(100));
        let err = client.hello().await.unwrap_err();
        assert_eq!(err.code, ErrorCode::HelperUnreachable);
    }
}
