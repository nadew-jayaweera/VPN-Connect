use image::{DynamicImage, Luma};
use qrcode::QrCode;
use vpnc_core::audit::AuditRepo;
use vpnc_core::clipboard::ClipboardImage;
use vpnc_core::error::ErrorCode;
use vpnc_core::import::import_clipboard;
use vpnc_core::profile::ProfileRepo;
use vpnc_core::store::{Store, DB_FILE_NAME};
use vpnc_core::{SystemClock, UuidGen};
use vpnc_testkit::FakeClipboard;

#[test]
fn fake_clipboard_cases() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap();
    let clock = SystemClock;
    let id_gen = UuidGen;
    let repo = ProfileRepo::new(&store, &clock, &id_gen);
    let audit = AuditRepo::new(&store, &clock);

    // 1. Unavailable
    let cb_unavail = FakeClipboard::unavailable();
    let err = import_clipboard(&repo, &audit, &cb_unavail).unwrap_err();
    assert_eq!(err.code, ErrorCode::ClipboardUnavailable);

    // 2. Empty
    let cb_empty = FakeClipboard::empty();
    let err = import_clipboard(&repo, &audit, &cb_empty).unwrap_err();
    assert_eq!(err.code, ErrorCode::ClipboardEmpty);

    // 3. Single-line text
    let cb_text = FakeClipboard::with_text(
        "vless://550e8400-e29b-41d4-a716-446655440001@cb1.example.com:443#CB1",
    );
    let rep1 = import_clipboard(&repo, &audit, &cb_text).unwrap();
    assert_eq!(rep1.imported_count(), 1);

    // 4. Multi-line text
    let cb_multi = FakeClipboard::with_text(
        "trojan://pw@cb2.example.com:443#CB2\nss://YWVzLTEyOC1nY206cHc@cb3.example.com:8388#CB3",
    );
    let rep2 = import_clipboard(&repo, &audit, &cb_multi).unwrap();
    assert_eq!(rep2.imported_count(), 2);

    // 5. Image with QR
    let qr_link = "vless://550e8400-e29b-41d4-a716-446655440004@cbqr.example.com:443#CBQR";
    let code = QrCode::new(qr_link.as_bytes()).unwrap();
    let luma = code
        .render::<Luma<u8>>()
        .quiet_zone(true)
        .module_dimensions(4, 4)
        .build();
    let rgba = DynamicImage::ImageLuma8(luma).to_rgba8();
    let cb_img = FakeClipboard::with_image(ClipboardImage {
        width: rgba.width() as usize,
        height: rgba.height() as usize,
        rgba: rgba.into_raw(),
    });
    let rep3 = import_clipboard(&repo, &audit, &cb_img).unwrap();
    assert_eq!(rep3.imported_count(), 1);
    assert_eq!(repo.list().unwrap().len(), 4);
}
