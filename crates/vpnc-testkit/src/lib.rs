//! Test helpers and fakes for VPN Connect (dev-only).

use vpnc_core::clipboard::{Clipboard, ClipboardImage};
use vpnc_core::error::{AppError, ErrorCode};

pub fn version() -> &'static str {
    vpnc_core::VERSION
}

pub enum FakeClipboard {
    Empty,
    Unavailable,
    Text(String),
    Image(ClipboardImage),
}

impl FakeClipboard {
    pub fn empty() -> Self {
        Self::Empty
    }

    pub fn unavailable() -> Self {
        Self::Unavailable
    }

    pub fn with_text(text: impl Into<String>) -> Self {
        Self::Text(text.into())
    }

    pub fn with_image(image: ClipboardImage) -> Self {
        Self::Image(image)
    }
}

impl Clipboard for FakeClipboard {
    fn read_text(&self) -> Result<Option<String>, AppError> {
        match self {
            FakeClipboard::Unavailable => Err(AppError::new(ErrorCode::ClipboardUnavailable)),
            FakeClipboard::Text(t) => Ok(Some(t.clone())),
            FakeClipboard::Empty | FakeClipboard::Image(_) => Ok(None),
        }
    }

    fn read_image(&self) -> Result<Option<ClipboardImage>, AppError> {
        match self {
            FakeClipboard::Unavailable => Err(AppError::new(ErrorCode::ClipboardUnavailable)),
            FakeClipboard::Image(img) => Ok(Some(img.clone())),
            FakeClipboard::Empty | FakeClipboard::Text(_) => Ok(None),
        }
    }
}
