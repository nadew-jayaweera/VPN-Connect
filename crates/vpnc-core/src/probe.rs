use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use reqwest::redirect::Policy;
use reqwest::{Client, Proxy};
use url::Url;

use crate::clock::Clock;
use crate::conn::backend::{BoxFuture, Verifier, VerifyOutcome};
use crate::error::{AppError, ErrorCode};
use crate::settings::SettingsRepo;
use crate::store::Store;

pub const MAX_PROBE_BODY_BYTES: usize = 1024 * 1024;
pub const MAX_REDIRECT_HOPS: usize = 3;
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_PROBE_DELAY: Duration = Duration::from_secs(1);
pub const DEFAULT_EXIT_IP_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub struct ProbeClient {
    client: Client,
}

impl ProbeClient {
    pub fn via_socks(port: u16, username: &str, password: &str) -> Result<Self, AppError> {
        let proxy_url = format!("socks5h://127.0.0.1:{port}");
        let proxy = Proxy::all(&proxy_url)
            .map_err(|e| AppError::new(ErrorCode::ConnectVerifyFailed).with_source(e))?
            .basic_auth(username, password);
        let client = Client::builder()
            .proxy(proxy)
            .redirect(redirect_policy())
            .user_agent(format!("vpnconnect/{}", crate::VERSION))
            .build()
            .map_err(|e| AppError::new(ErrorCode::ConnectVerifyFailed).with_source(e))?;
        Ok(Self { client })
    }

    pub fn direct() -> Result<Self, AppError> {
        let client = Client::builder()
            .no_proxy()
            .redirect(redirect_policy())
            .user_agent(format!("vpnconnect/{}", crate::VERSION))
            .build()
            .map_err(|e| AppError::new(ErrorCode::ConnectVerifyFailed).with_source(e))?;
        Ok(Self { client })
    }

    pub async fn get(&self, url: &str, timeout: Duration) -> Result<ProbeResponse, AppError> {
        validate_probe_url(url)?;

        let mut resp = self
            .client
            .get(url)
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| AppError::new(ErrorCode::ConnectVerifyFailed).with_source(e))?;

        let status = resp.status().as_u16();
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| AppError::new(ErrorCode::ConnectVerifyFailed).with_source(e))?
        {
            let remaining = MAX_PROBE_BODY_BYTES.saturating_sub(body.len());
            if remaining == 0 {
                break;
            }
            let take = remaining.min(chunk.len());
            body.extend_from_slice(&chunk[..take]);
            if body.len() >= MAX_PROBE_BODY_BYTES {
                break;
            }
        }

        Ok(ProbeResponse { status, body })
    }

    pub async fn head_timed(&self, url: &str, timeout: Duration) -> Result<f64, AppError> {
        validate_probe_url(url)?;
        let start = std::time::Instant::now();
        let resp = self
            .client
            .head(url)
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| AppError::new(ErrorCode::PingFailed).with_source(e))?;
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let _ = resp.status();
        Ok(elapsed_ms)
    }
}

fn redirect_policy() -> Policy {
    Policy::custom(|attempt| {
        if attempt.previous().len() > MAX_REDIRECT_HOPS {
            return attempt.error("too many redirects");
        }
        if validate_probe_url(attempt.url().as_str()).is_err() {
            return attempt.error("disallowed redirect URL");
        }
        attempt.follow()
    })
}

pub fn validate_probe_url(raw: &str) -> Result<(), AppError> {
    let parsed = Url::parse(raw)
        .map_err(|_| AppError::new(ErrorCode::SettingInvalid).with_param("key", "url"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| AppError::new(ErrorCode::SettingInvalid).with_param("key", "url"))?;
    if parsed.scheme() == "https" {
        return Ok(());
    }
    if cfg!(feature = "testkit") && parsed.scheme() == "http" && host == "127.0.0.1" {
        return Ok(());
    }
    Err(AppError::new(ErrorCode::SettingInvalid).with_param("key", "url"))
}

pub struct ProbeVerifier {
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    pub attempt_timeout: Duration,
    pub attempt_delay: Duration,
    pub exit_ip_timeout: Duration,
}

impl ProbeVerifier {
    pub fn new(store: Arc<Store>, clock: Arc<dyn Clock>) -> Self {
        Self {
            store,
            clock,
            attempt_timeout: DEFAULT_PROBE_TIMEOUT,
            attempt_delay: DEFAULT_PROBE_DELAY,
            exit_ip_timeout: DEFAULT_EXIT_IP_TIMEOUT,
        }
    }

    async fn single_probe(
        client: &ProbeClient,
        primary: &str,
        fallback: &str,
        timeout: Duration,
    ) -> bool {
        if let Ok(resp) = client.get(primary, timeout).await {
            if resp.status == 200 || resp.status == 204 {
                return true;
            }
        }
        if let Ok(resp) = client.get(fallback, timeout).await {
            if resp.status == 200 || resp.status == 204 {
                return true;
            }
        }
        false
    }

    async fn fetch_exit_ip(client: &ProbeClient, url: &str, timeout: Duration) -> Option<String> {
        let resp = client.get(url, timeout).await.ok()?;
        if !(200..300).contains(&resp.status) {
            return None;
        }
        let text = String::from_utf8(resp.body).ok()?;
        let trimmed = text.trim();
        trimmed.parse::<IpAddr>().ok().map(|ip| ip.to_string())
    }
}

impl Verifier for ProbeVerifier {
    fn verify<'a>(
        &'a self,
        probe_port: u16,
        username: &'a str,
        password: &'a str,
    ) -> BoxFuture<'a, Result<VerifyOutcome, AppError>> {
        Box::pin(async move {
            let (probe_url, fallback_url, exit_ip_enabled, exit_ip_url) = {
                let settings = SettingsRepo::new(&self.store, self.clock.as_ref());
                (
                    settings.get("probe_url")?,
                    settings.get("probe_fallback_url")?,
                    settings.get("exit_ip_enabled")? == "true",
                    settings.get("exit_ip_url")?,
                )
            };

            // Best-effort direct baseline exit IP.
            let direct_ip = if exit_ip_enabled {
                match ProbeClient::direct() {
                    Ok(direct) => {
                        Self::fetch_exit_ip(&direct, &exit_ip_url, self.exit_ip_timeout).await
                    }
                    Err(_) => None,
                }
            } else {
                None
            };

            let client = ProbeClient::via_socks(probe_port, username, password)?;

            let mut verified = false;
            for attempt in 0..3 {
                if Self::single_probe(&client, &probe_url, &fallback_url, self.attempt_timeout)
                    .await
                {
                    verified = true;
                    break;
                }
                if attempt < 2 && !self.attempt_delay.is_zero() {
                    tokio::time::sleep(self.attempt_delay).await;
                }
            }

            if !verified {
                return Err(AppError::new(ErrorCode::ConnectVerifyFailed));
            }

            let tunnel_ip = if exit_ip_enabled {
                Self::fetch_exit_ip(&client, &exit_ip_url, self.exit_ip_timeout).await
            } else {
                None
            };

            let exit_ip_unchanged = match (&direct_ip, &tunnel_ip) {
                (Some(d), Some(t)) => d == t,
                _ => false,
            };

            Ok(VerifyOutcome {
                exit_ip: tunnel_ip,
                exit_ip_unchanged,
            })
        })
    }

    fn probe_once<'a>(
        &'a self,
        probe_port: u16,
        username: &'a str,
        password: &'a str,
    ) -> BoxFuture<'a, Result<(), AppError>> {
        Box::pin(async move {
            let (probe_url, fallback_url) = {
                let settings = SettingsRepo::new(&self.store, self.clock.as_ref());
                (
                    settings.get("probe_url")?,
                    settings.get("probe_fallback_url")?,
                )
            };
            let client = ProbeClient::via_socks(probe_port, username, password)?;
            if Self::single_probe(&client, &probe_url, &fallback_url, self.attempt_timeout).await {
                Ok(())
            } else {
                Err(AppError::new(ErrorCode::ConnectVerifyFailed))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_https_url_rejected_without_testkit_feature() {
        let res = validate_probe_url("http://example.com/generate_204");
        assert_eq!(res.unwrap_err().code, ErrorCode::SettingInvalid);

        if !cfg!(feature = "testkit") {
            let loopback = validate_probe_url("http://127.0.0.1:8080/generate_204");
            assert_eq!(loopback.unwrap_err().code, ErrorCode::SettingInvalid);
        }

        assert!(validate_probe_url("https://www.gstatic.com/generate_204").is_ok());
    }
}
