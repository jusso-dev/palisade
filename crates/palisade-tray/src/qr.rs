//! QR code generation for the device mobile-approver link and sealed
//! challenge/response long requests using `palisade_proto::pki::qr` (#121, #146).

#![forbid(unsafe_code)]

use palisade_proto::approvals::challenge_response::{LONG_REQUEST_PREFIX, SealedLongRequest};
use palisade_proto::pki::qr::{QrCode, QrError};

/// Errors raised when building a tray QR code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrayQrError {
    /// Console base URL must use `https://` with no query string, fragment, or userinfo.
    InvalidConsoleUrl(&'static str),
    /// Device ID is empty or contains disallowed characters.
    InvalidDeviceId,
    /// Sealed long request blob is malformed.
    InvalidLongRequest,
    /// Underlying ISO/IEC 18004 QR encoder failed.
    Encode(QrError),
}

impl std::fmt::Display for TrayQrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConsoleUrl(msg) => write!(f, "invalid console URL for device QR: {msg}"),
            Self::InvalidDeviceId => f.write_str("invalid device_id for device QR"),
            Self::InvalidLongRequest => f.write_str("invalid sealed long request blob for QR"),
            Self::Encode(err) => write!(f, "QR encoding failed: {err}"),
        }
    }
}

impl std::error::Error for TrayQrError {}

/// Rendered QR payload produced for display in tray dialogs (#121, #146).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedQr {
    /// Exact text encoded inside the QR symbol (never contains secrets).
    pub payload: String,
    /// ISO/IEC 18004 QR version (`1..=25`).
    pub version: u8,
    /// Symbol width/height in modules (excluding quiet zone).
    pub size: usize,
    /// Compact Unicode half-block rendering for accessibility / text views.
    pub unicode: String,
    /// Portable ASCII rendering (`##` / `  `).
    pub ascii: String,
}

impl RenderedQr {
    fn from_qr(payload: String, qr: &QrCode) -> Self {
        Self {
            payload,
            version: qr.version(),
            size: qr.size(),
            unicode: qr.render_unicode(false),
            ascii: qr.render_ascii(),
        }
    }
}

/// Builds a device QR code encoding `https://<console>/m/device/<device_id>`
/// with no secrets, for the mobile approver PWA (#146).
pub fn encode_device_qr(
    console_base_url: &str,
    device_id: &str,
) -> Result<RenderedQr, TrayQrError> {
    let base = console_base_url.trim().trim_end_matches('/');
    let rest = base
        .strip_prefix("https://")
        .ok_or(TrayQrError::InvalidConsoleUrl("must use https://"))?;
    if rest.is_empty()
        || rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
        || rest.chars().any(char::is_whitespace)
    {
        return Err(TrayQrError::InvalidConsoleUrl(
            "must not contain userinfo, query, fragment, or whitespace",
        ));
    }

    let dev = device_id.trim();
    if dev.is_empty()
        || dev.len() > 128
        || !dev
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(TrayQrError::InvalidDeviceId);
    }

    let url = format!("{base}/m/device/{dev}");
    let qr = QrCode::encode_text(&url).map_err(TrayQrError::Encode)?;
    Ok(RenderedQr::from_qr(url, &qr))
}

/// Encodes a [`SealedLongRequest`] wire string (`PLR1.<b64>`) as a QR code for
/// the helpdesk challenge/response flow (#121).
pub fn encode_challenge_long_request_qr(wire_blob: &str) -> Result<RenderedQr, TrayQrError> {
    let trimmed = wire_blob.trim();
    if !trimmed.starts_with(LONG_REQUEST_PREFIX) {
        return Err(TrayQrError::InvalidLongRequest);
    }
    // Validate structure before rendering QR.
    SealedLongRequest::from_wire_string(trimmed).map_err(|_| TrayQrError::InvalidLongRequest)?;
    let qr = QrCode::encode_text(trimmed).map_err(TrayQrError::Encode)?;
    Ok(RenderedQr::from_qr(trimmed.to_owned(), &qr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::approvals::challenge_response::{
        ChallengeAction, HelpdeskKeyPair, LongRequestPayload,
    };

    #[test]
    fn device_qr_enforces_https_and_encodes_expected_path() {
        assert!(encode_device_qr("http://console.example", "dev-1").is_err());
        assert!(encode_device_qr("https://user:pass@console.example", "dev-1").is_err());
        assert!(encode_device_qr("https://console.example?tok=1", "dev-1").is_err());
        assert!(encode_device_qr("https://console.example", "../etc").is_err());

        let rendered = encode_device_qr("https://console.example/", "dev-42_a").unwrap();
        assert_eq!(
            rendered.payload,
            "https://console.example/m/device/dev-42_a"
        );
        assert!(rendered.size >= 21);
        assert!(!rendered.unicode.is_empty());
        assert!(!rendered.ascii.is_empty());
    }

    #[test]
    fn challenge_long_request_qr_round_trips_sealed_blob() {
        let helpdesk = HelpdeskKeyPair::from_secret_bytes([0x12; 32]);
        let payload = LongRequestPayload {
            endpoint_id: "ep-1".to_owned(),
            request_id: 55,
            file_sha256_hex: "aa".repeat(32),
            path: r"C:\Tools\app.exe".to_owned(),
            signer: None,
            version: None,
            user: "S-1-5-21-1-1001".to_owned(),
            action: ChallengeAction::Run,
        };
        let sealed = SealedLongRequest::seal(&payload, helpdesk.public_key()).unwrap();
        let wire = sealed.to_wire_string();
        let qr = encode_challenge_long_request_qr(&wire).unwrap();
        assert_eq!(qr.payload, wire);
        assert!(qr.size >= 21);
    }
}
