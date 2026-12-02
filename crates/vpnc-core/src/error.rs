use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    ValidationFailed,
    StaleEdit,
    ProfileNotFound,
    ProfileDuplicate,
    LinkUnsupportedScheme,
    LinkMalformed,
    LinkFieldInvalid,
    QrNotFound,
    QrDecodeFailed,
    ClipboardEmpty,
    ClipboardUnavailable,
    SettingInvalid,
    StorageError,
    EnvUnsupported,
    EngineNotFound,
    EngineVersionUnsupported,
    EngineConfigInvalid,
    EngineStartFailed,
    EngineStartTimeout,
    EngineCrashed,
    ConnectVerifyFailed,
    Busy,
    NotConnected,
    SwitchFailed,
    SwitchFailedRolledBack,
    TeardownIncomplete,
    HelperNotInstalled,
    HelperUnreachable,
    HelperUnauthorized,
    HelperProtocolMismatch,
    PrivilegeRequired,
    TestRunning,
    TestTimeout,
    TestAbortedDisconnected,
    PingFailed,
    SpeedEndpointUnreachable,
    SpeedTestFailed,
    PortalUnavailable,
    Internal,
}

impl ErrorCode {
    pub const ALL: &'static [ErrorCode] = &[
        ErrorCode::ValidationFailed,
        ErrorCode::StaleEdit,
        ErrorCode::ProfileNotFound,
        ErrorCode::ProfileDuplicate,
        ErrorCode::LinkUnsupportedScheme,
        ErrorCode::LinkMalformed,
        ErrorCode::LinkFieldInvalid,
        ErrorCode::QrNotFound,
        ErrorCode::QrDecodeFailed,
        ErrorCode::ClipboardEmpty,
        ErrorCode::ClipboardUnavailable,
        ErrorCode::SettingInvalid,
        ErrorCode::StorageError,
        ErrorCode::EnvUnsupported,
        ErrorCode::EngineNotFound,
        ErrorCode::EngineVersionUnsupported,
        ErrorCode::EngineConfigInvalid,
        ErrorCode::EngineStartFailed,
        ErrorCode::EngineStartTimeout,
        ErrorCode::EngineCrashed,
        ErrorCode::ConnectVerifyFailed,
        ErrorCode::Busy,
        ErrorCode::NotConnected,
        ErrorCode::SwitchFailed,
        ErrorCode::SwitchFailedRolledBack,
        ErrorCode::TeardownIncomplete,
        ErrorCode::HelperNotInstalled,
        ErrorCode::HelperUnreachable,
        ErrorCode::HelperUnauthorized,
        ErrorCode::HelperProtocolMismatch,
        ErrorCode::PrivilegeRequired,
        ErrorCode::TestRunning,
        ErrorCode::TestTimeout,
        ErrorCode::TestAbortedDisconnected,
        ErrorCode::PingFailed,
        ErrorCode::SpeedEndpointUnreachable,
        ErrorCode::SpeedTestFailed,
        ErrorCode::PortalUnavailable,
        ErrorCode::Internal,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::ValidationFailed => "VALIDATION_FAILED",
            ErrorCode::StaleEdit => "STALE_EDIT",
            ErrorCode::ProfileNotFound => "PROFILE_NOT_FOUND",
            ErrorCode::ProfileDuplicate => "PROFILE_DUPLICATE",
            ErrorCode::LinkUnsupportedScheme => "LINK_UNSUPPORTED_SCHEME",
            ErrorCode::LinkMalformed => "LINK_MALFORMED",
            ErrorCode::LinkFieldInvalid => "LINK_FIELD_INVALID",
            ErrorCode::QrNotFound => "QR_NOT_FOUND",
            ErrorCode::QrDecodeFailed => "QR_DECODE_FAILED",
            ErrorCode::ClipboardEmpty => "CLIPBOARD_EMPTY",
            ErrorCode::ClipboardUnavailable => "CLIPBOARD_UNAVAILABLE",
            ErrorCode::SettingInvalid => "SETTING_INVALID",
            ErrorCode::StorageError => "STORAGE_ERROR",
            ErrorCode::EnvUnsupported => "ENV_UNSUPPORTED",
            ErrorCode::EngineNotFound => "ENGINE_NOT_FOUND",
            ErrorCode::EngineVersionUnsupported => "ENGINE_VERSION_UNSUPPORTED",
            ErrorCode::EngineConfigInvalid => "ENGINE_CONFIG_INVALID",
            ErrorCode::EngineStartFailed => "ENGINE_START_FAILED",
            ErrorCode::EngineStartTimeout => "ENGINE_START_TIMEOUT",
            ErrorCode::EngineCrashed => "ENGINE_CRASHED",
            ErrorCode::ConnectVerifyFailed => "CONNECT_VERIFY_FAILED",
            ErrorCode::Busy => "BUSY",
            ErrorCode::NotConnected => "NOT_CONNECTED",
            ErrorCode::SwitchFailed => "SWITCH_FAILED",
            ErrorCode::SwitchFailedRolledBack => "SWITCH_FAILED_ROLLED_BACK",
            ErrorCode::TeardownIncomplete => "TEARDOWN_INCOMPLETE",
            ErrorCode::HelperNotInstalled => "HELPER_NOT_INSTALLED",
            ErrorCode::HelperUnreachable => "HELPER_UNREACHABLE",
            ErrorCode::HelperUnauthorized => "HELPER_UNAUTHORIZED",
            ErrorCode::HelperProtocolMismatch => "HELPER_PROTOCOL_MISMATCH",
            ErrorCode::PrivilegeRequired => "PRIVILEGE_REQUIRED",
            ErrorCode::TestRunning => "TEST_RUNNING",
            ErrorCode::TestTimeout => "TEST_TIMEOUT",
            ErrorCode::TestAbortedDisconnected => "TEST_ABORTED_DISCONNECTED",
            ErrorCode::PingFailed => "PING_FAILED",
            ErrorCode::SpeedEndpointUnreachable => "SPEED_ENDPOINT_UNREACHABLE",
            ErrorCode::SpeedTestFailed => "SPEED_TEST_FAILED",
            ErrorCode::PortalUnavailable => "PORTAL_UNAVAILABLE",
            ErrorCode::Internal => "INTERNAL",
        }
    }

    pub fn message_key(self) -> String {
        format!("error.{}", self.as_str().to_ascii_lowercase())
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug)]
pub struct AppError {
    pub code: ErrorCode,
    pub params: BTreeMap<String, String>,
    pub retryable: bool,
    pub source: Option<Box<dyn StdError + Send + Sync>>,
}

impl AppError {
    pub fn new(code: ErrorCode) -> Self {
        Self {
            code,
            params: BTreeMap::new(),
            retryable: false,
            source: None,
        }
    }

    pub fn with_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.insert(key.into(), value.into());
        self
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    pub fn with_source(mut self, source: impl StdError + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    pub fn message_key(&self) -> String {
        self.code.message_key()
    }

    pub fn localized(&self, i18n: &crate::i18n::I18n) -> String {
        i18n.t(&self.message_key(), Some(&self.params))
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code.as_str())
    }
}

impl StdError for AppError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn StdError + 'static))
    }
}

impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        AppError::new(ErrorCode::StorageError).with_source(err)
    }
}

impl From<rusqlite::Error> for AppError {
    fn from(err: rusqlite::Error) -> Self {
        AppError::new(ErrorCode::StorageError).with_source(err)
    }
}

impl From<serde_json::Error> for AppError {
    fn from(err: serde_json::Error) -> Self {
        AppError::new(ErrorCode::Internal).with_source(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn error_codes_match_fixture_exactly() {
        let fixture = include_str!("../../../tests/fixtures/error_codes.txt");
        let expected: BTreeSet<String> = fixture
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(ToOwned::to_owned)
            .collect();

        let actual: BTreeSet<String> = ErrorCode::ALL
            .iter()
            .map(|c| c.as_str().to_string())
            .collect();

        assert_eq!(actual.len(), ErrorCode::ALL.len(), "duplicate ErrorCode");
        assert_eq!(actual, expected, "ErrorCode set must match fixture");
    }

    #[test]
    fn message_keys_are_lowercase_prefixed() {
        for &code in ErrorCode::ALL {
            let err = AppError::new(code);
            let expected = format!("error.{}", code.as_str().to_ascii_lowercase());
            assert_eq!(err.message_key(), expected);
        }
    }

    #[test]
    fn from_conversions_map_to_expected_codes() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
        assert_eq!(AppError::from(io_err).code, ErrorCode::StorageError);

        let sql_err = rusqlite::Error::InvalidQuery;
        assert_eq!(AppError::from(sql_err).code, ErrorCode::StorageError);

        let json_err = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        assert_eq!(AppError::from(json_err).code, ErrorCode::Internal);
    }
}
