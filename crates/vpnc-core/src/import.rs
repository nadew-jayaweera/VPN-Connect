use image::{DynamicImage, GrayImage, ImageFormat, RgbaImage};
use serde::{Deserialize, Serialize};

use crate::audit::{AuditEvent, AuditOutcome, AuditRepo, NewAuditEntry};
use crate::clipboard::{Clipboard, ClipboardImage};
use crate::error::{AppError, ErrorCode};
use crate::link;
use crate::profile::{ImportSource, ProfileRepo};

pub const MAX_IMPORT_TEXT_BYTES: usize = 1024 * 1024;
pub const MAX_IMPORT_LINKS: usize = 500;
pub const MAX_QR_IMAGE_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportOutcome {
    Imported,
    Duplicate,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportItem {
    pub line: usize,
    pub outcome: ImportOutcome,
    pub profile_id: Option<String>,
    pub duplicate_of: Option<String>,
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub items: Vec<ImportItem>,
}

impl ImportReport {
    pub fn imported_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.outcome == ImportOutcome::Imported)
            .count()
    }

    pub fn duplicate_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.outcome == ImportOutcome::Duplicate)
            .count()
    }

    pub fn failed_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.outcome == ImportOutcome::Failed)
            .count()
    }
}

pub fn import_text(
    repo: &ProfileRepo<'_>,
    audit: &AuditRepo<'_>,
    text: &str,
    source: ImportSource,
) -> Result<ImportReport, AppError> {
    if text.len() > MAX_IMPORT_TEXT_BYTES {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "text")
            .with_param("reason", "exceeds 1 MiB limit"));
    }

    let mut tokens: Vec<(usize, &str)> = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_num = idx + 1;
        for token in line.split_whitespace() {
            tokens.push((line_num, token));
        }
    }

    if tokens.len() > MAX_IMPORT_LINKS {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "text")
            .with_param("reason", "exceeds 500 links limit"));
    }

    let mut items = Vec::with_capacity(tokens.len());
    for (line, token) in tokens {
        if !starts_with_scheme(token) {
            items.push(ImportItem {
                line,
                outcome: ImportOutcome::Failed,
                profile_id: None,
                duplicate_of: None,
                error_code: Some(ErrorCode::LinkMalformed.as_str().to_string()),
            });
            continue;
        }

        let spec = match link::parse(token) {
            Ok(s) => s,
            Err(err) => {
                items.push(ImportItem {
                    line,
                    outcome: ImportOutcome::Failed,
                    profile_id: None,
                    duplicate_of: None,
                    error_code: Some(err.code.as_str().to_string()),
                });
                continue;
            }
        };

        match repo.create(&spec, source) {
            Ok(profile) => {
                audit.append(&NewAuditEntry {
                    event: AuditEvent::ProfileImported,
                    profile_id: Some(profile.id.clone()),
                    session_id: None,
                    outcome: AuditOutcome::Ok,
                    error_code: None,
                    detail: Some(source.as_str().to_string()),
                })?;
                items.push(ImportItem {
                    line,
                    outcome: ImportOutcome::Imported,
                    profile_id: Some(profile.id),
                    duplicate_of: None,
                    error_code: None,
                });
            }
            Err(err) if err.code == ErrorCode::ProfileDuplicate => {
                items.push(ImportItem {
                    line,
                    outcome: ImportOutcome::Duplicate,
                    profile_id: None,
                    duplicate_of: err.params.get("duplicate_of").cloned(),
                    error_code: Some(ErrorCode::ProfileDuplicate.as_str().to_string()),
                });
            }
            Err(err) => {
                items.push(ImportItem {
                    line,
                    outcome: ImportOutcome::Failed,
                    profile_id: None,
                    duplicate_of: None,
                    error_code: Some(err.code.as_str().to_string()),
                });
            }
        }
    }

    Ok(ImportReport { items })
}

fn starts_with_scheme(token: &str) -> bool {
    let Some((scheme, _)) = token.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
}

pub fn decode_qr(bytes: &[u8]) -> Result<Vec<String>, AppError> {
    if bytes.is_empty() || bytes.len() > MAX_QR_IMAGE_BYTES {
        return Err(AppError::new(ErrorCode::QrDecodeFailed));
    }

    let fmt = image::guess_format(bytes).map_err(|_| AppError::new(ErrorCode::QrDecodeFailed))?;
    if !matches!(
        fmt,
        ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP | ImageFormat::Gif
    ) {
        return Err(AppError::new(ErrorCode::QrDecodeFailed));
    }

    let img = image::load_from_memory_with_format(bytes, fmt)
        .map_err(|_| AppError::new(ErrorCode::QrDecodeFailed))?;
    decode_qr_luma(img.to_luma8())
}

pub fn decode_qr_rgba(img: &ClipboardImage) -> Result<Vec<String>, AppError> {
    let width = u32::try_from(img.width).map_err(|_| AppError::new(ErrorCode::QrDecodeFailed))?;
    let height = u32::try_from(img.height).map_err(|_| AppError::new(ErrorCode::QrDecodeFailed))?;
    let rgba = RgbaImage::from_raw(width, height, img.rgba.clone())
        .ok_or_else(|| AppError::new(ErrorCode::QrDecodeFailed))?;
    let luma = DynamicImage::ImageRgba8(rgba).to_luma8();
    decode_qr_luma(luma)
}

fn decode_qr_luma(luma: GrayImage) -> Result<Vec<String>, AppError> {
    let mut prepared = rqrr::PreparedImage::prepare(luma);
    let grids = prepared.detect_grids();
    let mut decoded = Vec::new();
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            decoded.push(content);
        }
    }
    if decoded.is_empty() {
        return Err(AppError::new(ErrorCode::QrNotFound));
    }
    Ok(decoded)
}

pub fn import_qr_bytes(
    repo: &ProfileRepo<'_>,
    audit: &AuditRepo<'_>,
    bytes: &[u8],
) -> Result<ImportReport, AppError> {
    let payloads = decode_qr(bytes)?;
    let joined = payloads.join("\n");
    import_text(repo, audit, &joined, ImportSource::Qr)
}

pub fn import_clipboard(
    repo: &ProfileRepo<'_>,
    audit: &AuditRepo<'_>,
    clipboard: &dyn Clipboard,
) -> Result<ImportReport, AppError> {
    if let Some(text) = clipboard.read_text()? {
        if !text.trim().is_empty() {
            return import_text(repo, audit, &text, ImportSource::Clipboard);
        }
    }

    if let Some(img) = clipboard.read_image()? {
        let payloads = decode_qr_rgba(&img)?;
        let joined = payloads.join("\n");
        return import_text(repo, audit, &joined, ImportSource::Clipboard);
    }

    Err(AppError::new(ErrorCode::ClipboardEmpty))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::{SystemClock, UuidGen};
    use crate::store::{Store, DB_FILE_NAME};
    use image::{ImageBuffer, Luma, Rgb};
    use qrcode::QrCode;
    use std::io::Cursor;

    fn render_qr_bytes(payload: &str, fmt: ImageFormat) -> Vec<u8> {
        let code = QrCode::new(payload.as_bytes()).unwrap();
        let img = code
            .render::<Luma<u8>>()
            .quiet_zone(true)
            .module_dimensions(4, 4)
            .build();
        let dyn_img = match fmt {
            ImageFormat::Jpeg => {
                DynamicImage::ImageRgb8(ImageBuffer::from_fn(img.width(), img.height(), |x, y| {
                    let v = img.get_pixel(x, y)[0];
                    Rgb([v, v, v])
                }))
            }
            _ => DynamicImage::ImageLuma8(img),
        };
        let mut buf = Cursor::new(Vec::new());
        dyn_img.write_to(&mut buf, fmt).unwrap();
        buf.into_inner()
    }

    #[test]
    fn multiline_import_report_counts_lines_codes_and_audit() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap();
        let clock = SystemClock;
        let id_gen = UuidGen;
        let repo = ProfileRepo::new(&store, &clock, &id_gen);
        let audit = AuditRepo::new(&store, &clock);

        let l1 = "vless://550e8400-e29b-41d4-a716-446655440001@a.example.com:443#One";
        let l2 = "trojan://pw1@b.example.com:443#Two";
        let l3 = "ss://YWVzLTEyOC1nY206cHc@c.example.com:8388#Three";
        let text = format!("{l1}\n{l2}\n{l3}\n{l1}\nnot-a-link\nhttp://unsupported.example.com:80");

        let report = import_text(&repo, &audit, &text, ImportSource::Text).unwrap();
        assert_eq!(report.imported_count(), 3);
        assert_eq!(report.duplicate_count(), 1);
        assert_eq!(report.failed_count(), 2);

        assert_eq!(report.items[0].line, 1);
        assert_eq!(report.items[0].outcome, ImportOutcome::Imported);
        assert_eq!(report.items[3].line, 4);
        assert_eq!(report.items[3].outcome, ImportOutcome::Duplicate);
        assert_eq!(report.items[3].duplicate_of, report.items[0].profile_id);
        assert_eq!(report.items[4].line, 5);
        assert_eq!(
            report.items[4].error_code.as_deref(),
            Some("LINK_MALFORMED")
        );
        assert_eq!(report.items[5].line, 6);
        assert_eq!(
            report.items[5].error_code.as_deref(),
            Some("LINK_UNSUPPORTED_SCHEME")
        );

        let imported_audits: usize = audit
            .list(20, None)
            .unwrap()
            .into_iter()
            .filter(|e| e.event == AuditEvent::ProfileImported)
            .count();
        assert_eq!(imported_audits, 3);
    }

    #[test]
    fn limits_501_links_and_1mib_plus_1_reject_and_import_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap();
        let clock = SystemClock;
        let id_gen = UuidGen;
        let repo = ProfileRepo::new(&store, &clock, &id_gen);
        let audit = AuditRepo::new(&store, &clock);

        let many = (0..501)
            .map(|i| format!("trojan://pw{i}@h{i}.example.com:443#N{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let err = import_text(&repo, &audit, &many, ImportSource::Text).unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert!(repo.list().unwrap().is_empty());

        let too_big = "a".repeat(MAX_IMPORT_TEXT_BYTES + 1);
        let err2 = import_text(&repo, &audit, &too_big, ImportSource::Text).unwrap_err();
        assert_eq!(err2.code, ErrorCode::ValidationFailed);
        assert!(repo.list().unwrap().is_empty());
    }

    #[test]
    fn qr_png_jpeg_empty_and_corrupt() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap();
        let clock = SystemClock;
        let id_gen = UuidGen;
        let repo = ProfileRepo::new(&store, &clock, &id_gen);
        let audit = AuditRepo::new(&store, &clock);

        let link_png = "vless://550e8400-e29b-41d4-a716-446655440010@qr1.example.com:443#QR1";
        let png_bytes = render_qr_bytes(link_png, ImageFormat::Png);
        let rep_png = import_qr_bytes(&repo, &audit, &png_bytes).unwrap();
        assert_eq!(rep_png.imported_count(), 1);

        let link_jpg = "vless://550e8400-e29b-41d4-a716-446655440011@qr2.example.com:443#QR2";
        let jpg_bytes = render_qr_bytes(link_jpg, ImageFormat::Jpeg);
        let rep_jpg = import_qr_bytes(&repo, &audit, &jpg_bytes).unwrap();
        assert_eq!(rep_jpg.imported_count(), 1);

        // Blank image -> QR_NOT_FOUND
        let blank = DynamicImage::ImageLuma8(ImageBuffer::from_pixel(64, 64, Luma([255u8])));
        let mut blank_bytes = Cursor::new(Vec::new());
        blank.write_to(&mut blank_bytes, ImageFormat::Png).unwrap();
        let err_none = decode_qr(&blank_bytes.into_inner()).unwrap_err();
        assert_eq!(err_none.code, ErrorCode::QrNotFound);

        // Corrupt bytes -> QR_DECODE_FAILED
        let err_corrupt = decode_qr(b"not-an-image").unwrap_err();
        assert_eq!(err_corrupt.code, ErrorCode::QrDecodeFailed);
    }
}
