use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::process::Command;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::engine::config::DEFAULT_TUN_NAME;
use crate::error::{AppError, ErrorCode};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NetworkSnapshot {
    pub routes_v4: Vec<String>,
    pub routes_v6: Vec<String>,
    pub rules_v4: Vec<String>,
    pub rules_v6: Vec<String>,
    pub interfaces: Vec<String>,
    pub resolver_state: String,
    pub nft_ruleset_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Difference {
    pub category: String,
    pub detail: String,
}

pub trait NetworkGuard: Send + Sync {
    fn snapshot(&self) -> BoxFuture<'_, Result<NetworkSnapshot, AppError>>;
    fn diff<'a>(
        &'a self,
        snap: &'a NetworkSnapshot,
    ) -> BoxFuture<'a, Result<Vec<Difference>, AppError>>;
    fn restore<'a>(&'a self, snap: &'a NetworkSnapshot) -> BoxFuture<'a, Result<(), AppError>>;
    fn cleanup_stale(&self) -> BoxFuture<'_, Result<(), AppError>>;
}

#[derive(Debug, Clone)]
pub struct LinuxNetworkGuard {
    pub tun_name: String,
}

impl Default for LinuxNetworkGuard {
    fn default() -> Self {
        Self {
            tun_name: DEFAULT_TUN_NAME.to_string(),
        }
    }
}

impl LinuxNetworkGuard {
    pub fn new(tun_name: impl Into<String>) -> Self {
        Self {
            tun_name: tun_name.into(),
        }
    }

    fn take_snapshot_sync(&self) -> Result<NetworkSnapshot, AppError> {
        let routes_v4 = run_lines("ip", &["-4", "route", "show", "table", "all"])?;
        let routes_v6 = run_lines("ip", &["-6", "route", "show", "table", "all"])?;
        let rules_v4 = run_lines("ip", &["-4", "rule", "show"])?;
        let rules_v6 = run_lines("ip", &["-6", "rule", "show"])?;
        let interfaces = list_interfaces()?;
        let resolver_state = read_resolver_state();
        let nft_ruleset_hash = read_nft_hash();

        Ok(NetworkSnapshot {
            routes_v4,
            routes_v6,
            rules_v4,
            rules_v6,
            interfaces,
            resolver_state,
            nft_ruleset_hash,
        })
    }

    fn diff_sync(&self, snap: &NetworkSnapshot) -> Result<Vec<Difference>, AppError> {
        let cur = self.take_snapshot_sync()?;
        let mut diffs = Vec::new();

        if cur.interfaces.iter().any(|i| i == &self.tun_name) {
            diffs.push(Difference {
                category: "interface".to_string(),
                detail: format!("{} still present", self.tun_name),
            });
        }
        compare_vecs("routes_v4", &snap.routes_v4, &cur.routes_v4, &mut diffs);
        compare_vecs("routes_v6", &snap.routes_v6, &cur.routes_v6, &mut diffs);
        compare_vecs("rules_v4", &snap.rules_v4, &cur.rules_v4, &mut diffs);
        compare_vecs("rules_v6", &snap.rules_v6, &cur.rules_v6, &mut diffs);
        compare_vecs("interfaces", &snap.interfaces, &cur.interfaces, &mut diffs);

        if cur.resolver_state != snap.resolver_state {
            diffs.push(Difference {
                category: "resolver".to_string(),
                detail: "resolver state differs from snapshot".to_string(),
            });
        }
        if cur.nft_ruleset_hash != snap.nft_ruleset_hash {
            diffs.push(Difference {
                category: "nft".to_string(),
                detail: "nft ruleset hash differs from snapshot".to_string(),
            });
        }

        Ok(diffs)
    }

    fn cleanup_vpnc_artifacts(&self) -> Result<(), AppError> {
        // 1. Remove routes referencing tun_name (IPv4 and IPv6)
        for family in ["-4", "-6"] {
            if let Ok(lines) = run_lines("ip", &[family, "route", "show", "table", "all"]) {
                for line in lines {
                    if line_mentions_dev(&line, &self.tun_name) {
                        delete_route_line(family, &line);
                    }
                }
            }
        }

        // 2. Remove ip rules referencing tun_name or sing-box fwmark/lookup tables
        for family in ["-4", "-6"] {
            if let Ok(lines) = run_lines("ip", &[family, "rule", "show"]) {
                for line in lines {
                    if line_mentions_dev(&line, &self.tun_name) || line_is_singbox_rule(&line) {
                        if let Some(pref) = parse_rule_pref(&line) {
                            let _ = Command::new("ip")
                                .args([family, "rule", "del", "pref", &pref])
                                .output();
                        }
                    }
                }
            }
        }

        // 3. Revert resolvectl for tun_name if available
        let _ = Command::new("resolvectl")
            .args(["revert", &self.tun_name])
            .output();

        // 4. Delete tun interface if present
        let _ = Command::new("ip")
            .args(["link", "del", "dev", &self.tun_name])
            .output();

        // 5. Remove only sing-box / vpnc nft tables if nft exists (never flush unrelated tables)
        if let Ok(tables) = run_lines("nft", &["list", "tables"]) {
            for line in tables {
                // Format: "table inet sing-box" or "table ip6 sing-box"
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 && parts[0] == "table" {
                    let family = parts[1];
                    let name = parts[2];
                    if name == "sing-box" || name.contains(&self.tun_name) {
                        let _ = Command::new("nft")
                            .args(["delete", "table", family, name])
                            .output();
                    }
                }
            }
        }

        Ok(())
    }
}

impl NetworkGuard for LinuxNetworkGuard {
    fn snapshot(&self) -> BoxFuture<'_, Result<NetworkSnapshot, AppError>> {
        Box::pin(async move {
            let this = self.clone();
            tokio::task::spawn_blocking(move || this.take_snapshot_sync())
                .await
                .map_err(|e| {
                    AppError::new(ErrorCode::Internal)
                        .with_param("reason", "snapshot task failed")
                        .with_source(e)
                })?
        })
    }

    fn diff<'a>(
        &'a self,
        snap: &'a NetworkSnapshot,
    ) -> BoxFuture<'a, Result<Vec<Difference>, AppError>> {
        Box::pin(async move {
            let this = self.clone();
            let snap = snap.clone();
            tokio::task::spawn_blocking(move || this.diff_sync(&snap))
                .await
                .map_err(|e| {
                    AppError::new(ErrorCode::Internal)
                        .with_param("reason", "diff task failed")
                        .with_source(e)
                })?
        })
    }

    fn restore<'a>(&'a self, _snap: &'a NetworkSnapshot) -> BoxFuture<'a, Result<(), AppError>> {
        Box::pin(async move {
            let this = self.clone();
            tokio::task::spawn_blocking(move || this.cleanup_vpnc_artifacts())
                .await
                .map_err(|e| {
                    AppError::new(ErrorCode::Internal)
                        .with_param("reason", "restore task failed")
                        .with_source(e)
                })?
        })
    }

    fn cleanup_stale(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            let this = self.clone();
            tokio::task::spawn_blocking(move || this.cleanup_vpnc_artifacts())
                .await
                .map_err(|e| {
                    AppError::new(ErrorCode::Internal)
                        .with_param("reason", "cleanup_stale task failed")
                        .with_source(e)
                })?
        })
    }
}

fn run_lines(bin: &str, args: &[&str]) -> Result<Vec<String>, AppError> {
    let output = Command::new(bin).args(args).output().map_err(|e| {
        AppError::new(ErrorCode::TeardownIncomplete)
            .with_param("reason", format!("failed to execute {bin}"))
            .with_source(e)
    })?;
    if !output.status.success() {
        return Err(AppError::new(ErrorCode::TeardownIncomplete)
            .with_param("reason", format!("{bin} exited non-zero")));
    }
    let mut lines: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    lines.sort();
    Ok(lines)
}

fn list_interfaces() -> Result<Vec<String>, AppError> {
    let lines = run_lines("ip", &["-o", "link", "show"])?;
    let mut names = Vec::new();
    for line in lines {
        // Format: "1: lo: <LOOPBACK,UP,...> ..."
        if let Some(after_idx) = line.split_once(": ") {
            if let Some(name_part) = after_idx.1.split(':').next() {
                let name = name_part.split('@').next().unwrap_or(name_part).trim();
                if !name.is_empty() {
                    names.push(name.to_string());
                }
            }
        }
    }
    names.sort();
    Ok(names)
}

fn read_resolver_state() -> String {
    if let Ok(out) = Command::new("resolvectl").arg("status").output() {
        if out.status.success() {
            return sha256_hex(&out.stdout);
        }
    }
    if let Ok(bytes) = fs::read("/etc/resolv.conf") {
        return sha256_hex(&bytes);
    }
    String::new()
}

fn read_nft_hash() -> Option<String> {
    let out = Command::new("nft")
        .args(["list", "ruleset"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(sha256_hex(&out.stdout))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn compare_vecs(category: &str, expected: &[String], actual: &[String], out: &mut Vec<Difference>) {
    if expected != actual {
        for item in actual {
            if !expected.contains(item) {
                out.push(Difference {
                    category: category.to_string(),
                    detail: format!("added: {item}"),
                });
            }
        }
        for item in expected {
            if !actual.contains(item) {
                out.push(Difference {
                    category: category.to_string(),
                    detail: format!("missing: {item}"),
                });
            }
        }
    }
}

fn line_mentions_dev(line: &str, dev: &str) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    tokens.windows(2).any(|w| w[0] == "dev" && w[1] == dev)
}

fn line_is_singbox_rule(line: &str) -> bool {
    // sing-box auto_route adds fwmark or lookup table rules with non-standard table ids (>= 2022)
    // Only match explicit sing-box / tun table markers, never standard main/local/default.
    let tokens: Vec<&str> = line.split_whitespace().collect();
    for w in tokens.windows(2) {
        if w[0] == "lookup" {
            if let Ok(table_id) = w[1].parse::<u32>() {
                if table_id >= 2022 {
                    return true;
                }
            }
        }
    }
    false
}

fn parse_rule_pref(line: &str) -> Option<String> {
    let colon = line.split(':').next()?.trim();
    if colon.chars().all(|c| c.is_ascii_digit()) && !colon.is_empty() {
        Some(colon.to_string())
    } else {
        None
    }
}

fn delete_route_line(family: &str, line: &str) {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.is_empty() {
        return;
    }
    let dest = tokens[0];
    let mut args = vec![family, "route", "del", dest];
    if let Some(pos) = tokens.iter().position(|t| *t == "table") {
        if let Some(tbl) = tokens.get(pos + 1) {
            args.push("table");
            args.push(tbl);
        }
    }
    let _ = Command::new("ip").args(&args).output();
}
