use crate::error::{AppError, ErrorCode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardImage {
    pub width: usize,
    pub height: usize,
    pub rgba: Vec<u8>,
}

pub trait Clipboard: Send + Sync {
    fn read_text(&self) -> Result<Option<String>, AppError>;
    fn read_image(&self) -> Result<Option<ClipboardImage>, AppError>;
}

#[derive(Debug, Default)]
pub struct ArboardClipboard;

impl Clipboard for ArboardClipboard {
    fn read_text(&self) -> Result<Option<String>, AppError> {
        let mut cb = arboard::Clipboard::new().map_err(map_arboard_init_err)?;
        match cb.get_text() {
            Ok(text) => Ok(Some(text)),
            Err(arboard::Error::ContentNotAvailable) => Ok(None),
            Err(_) => Err(AppError::new(ErrorCode::ClipboardUnavailable)),
        }
    }

    fn read_image(&self) -> Result<Option<ClipboardImage>, AppError> {
        let mut cb = arboard::Clipboard::new().map_err(map_arboard_init_err)?;
        match cb.get_image() {
            Ok(img) => Ok(Some(ClipboardImage {
                width: img.width,
                height: img.height,
                rgba: img.bytes.into_owned(),
            })),
            Err(arboard::Error::ContentNotAvailable) => Ok(None),
            Err(_) => Err(AppError::new(ErrorCode::ClipboardUnavailable)),
        }
    }
}

fn map_arboard_init_err(_err: arboard::Error) -> AppError {
    AppError::new(ErrorCode::ClipboardUnavailable)
}
