use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Verifying,
    Connected,
    Disconnecting,
    Switching,
    Failed,
}

impl ConnectionState {
    pub const ALL: &'static [ConnectionState] = &[
        ConnectionState::Disconnected,
        ConnectionState::Connecting,
        ConnectionState::Verifying,
        ConnectionState::Connected,
        ConnectionState::Disconnecting,
        ConnectionState::Switching,
        ConnectionState::Failed,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            ConnectionState::Disconnected => "disconnected",
            ConnectionState::Connecting => "connecting",
            ConnectionState::Verifying => "verifying",
            ConnectionState::Connected => "connected",
            ConnectionState::Disconnecting => "disconnecting",
            ConnectionState::Switching => "switching",
            ConnectionState::Failed => "failed",
        }
    }

    pub fn i18n_key(self) -> String {
        format!("state.{}", self.as_str())
    }
}

impl fmt::Display for ConnectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionMode {
    Tun,
    Proxy,
}

impl ConnectionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            ConnectionMode::Tun => "tun",
            ConnectionMode::Proxy => "proxy",
        }
    }
}

impl fmt::Display for ConnectionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
