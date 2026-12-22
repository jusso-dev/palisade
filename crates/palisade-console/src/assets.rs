//! Embedded static asset registry with SHA-256 content-hashed URLs and
//! Subresource Integrity (SRI) digests (#136, #229).

use std::fmt::Write as _;

use sha2::{Digest, Sha256};

/// Embedded console stylesheet (`assets/console.css`).
pub const CONSOLE_CSS: &str = include_str!("../assets/console.css");

/// Embedded strict-CSP console script (`assets/console.js`).
pub const CONSOLE_JS: &str = include_str!("../assets/console.js");

/// Embedded text font, a Latin subset of Geist with weights 400 to 700 (SIL Open
/// Font License 1.1, `assets/fonts/OFL.txt`).
const FONT_SANS: &[u8] = include_bytes!("../assets/fonts/geist.woff2");

/// Embedded monospace font, a Latin subset of Geist Mono with weights 400 to
/// 600 (same licence).
const FONT_MONO: &[u8] = include_bytes!("../assets/fonts/geist-mono.woff2");

/// Recommended `Cache-Control` header value for content-hashed static assets.
pub const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

/// A single embedded static asset with deterministic SHA-256 metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticAsset {
    /// Logical asset name (e.g. `console.css`).
    pub logical_name: &'static str,
    /// Content-hashed immutable path (e.g. `/assets/console.<hash12>.css`).
    pub hashed_path: String,
    /// HTTP `Content-Type` header value.
    pub content_type: &'static str,
    /// Raw asset body.
    pub body: &'static [u8],
    /// Lowercase hex SHA-256 digest of `body`.
    pub sha256_hex: String,
    /// Strong HTTP ETag (`"<sha256_hex>"`).
    pub etag: String,
    /// Standard base64 Subresource Integrity value (`sha256-...`).
    pub sri_integrity: String,
}

/// Registry of all embedded static assets served by the console.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetRegistry {
    /// Embedded stylesheet asset.
    pub css: StaticAsset,
    /// Embedded external JavaScript asset.
    pub js: StaticAsset,
    /// Embedded fonts. The stylesheet names their hashed paths.
    pub fonts: [StaticAsset; 2],
}

impl Default for AssetRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl AssetRegistry {
    /// Constructs the embedded asset registry, hashing every asset with SHA-256.
    #[must_use]
    pub fn new() -> Self {
        Self {
            css: build_asset(
                "console.css",
                "console",
                "css",
                "text/css; charset=utf-8",
                CONSOLE_CSS.as_bytes(),
            ),
            js: build_asset(
                "console.js",
                "console",
                "js",
                "application/javascript; charset=utf-8",
                CONSOLE_JS.as_bytes(),
            ),
            fonts: [
                build_asset("geist.woff2", "geist", "woff2", "font/woff2", FONT_SANS),
                build_asset(
                    "geist-mono.woff2",
                    "geist-mono",
                    "woff2",
                    "font/woff2",
                    FONT_MONO,
                ),
            ],
        }
    }

    /// Looks up an embedded asset by its content-hashed URL path or logical path.
    #[must_use]
    pub fn lookup(&self, path: &str) -> Option<&StaticAsset> {
        if path == self.css.hashed_path || path == "/assets/console.css" {
            return Some(&self.css);
        }
        if path == self.js.hashed_path || path == "/assets/console.js" {
            return Some(&self.js);
        }
        self.fonts.iter().find(|f| path == f.hashed_path)
    }

    /// Returns a strict `Content-Security-Policy` header value compatible with
    /// the embedded console assets and an optional per-request nonce (#136, #229).
    #[must_use]
    pub fn content_security_policy(nonce: Option<&str>) -> String {
        let style_src = match nonce {
            Some(n)
                if !n.is_empty()
                    && n.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
            {
                format!("'self' 'nonce-{n}'")
            }
            _ => "'self'".to_owned(),
        };
        format!(
            "default-src 'self'; script-src 'self'; style-src {style_src}; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"
        )
    }
}

fn build_asset(
    logical_name: &'static str,
    stem: &str,
    ext: &str,
    content_type: &'static str,
    body: &'static [u8],
) -> StaticAsset {
    let digest = Sha256::digest(body);
    let sha256_hex = hex_lower(&digest);
    let short = &sha256_hex[..12];
    let hashed_path = format!("/assets/{stem}.{short}.{ext}");
    let etag = format!("\"{sha256_hex}\"");
    let sri_integrity = format!("sha256-{}", base64_standard(&digest));
    StaticAsset {
        logical_name,
        hashed_path,
        content_type,
        body,
        sha256_hex,
        etag,
        sri_integrity,
    }
}

/// Formats bytes as lowercase hexadecimal.
#[must_use]
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Minimal pure-Rust RFC 4648 standard Base64 encoder for SRI digests.
fn base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((triple >> 6) & 0x3f) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(triple & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}
