//! Mark-of-the-Web parser for the `Zone.Identifier` alternate data stream.

#![forbid(unsafe_code)]

/// Maximum number of bytes parsed from a `Zone.Identifier` stream.
pub const MAX_ZONE_IDENTIFIER_BYTES: usize = 64 * 1024;
/// Maximum number of warnings retained per parse.
pub const MAX_MOTW_WARNINGS: usize = 32;

const KNOWN_KEYS: [&str; 5] = [
    "zoneid",
    "appzoneid",
    "hosturl",
    "referrerurl",
    "lastwriterpackagefamilyname",
];

/// Windows URL security zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Zone {
    /// 0: local computer.
    LocalMachine,
    /// 1: local intranet.
    Intranet,
    /// 2: trusted sites.
    Trusted,
    /// 3: internet.
    Internet,
    /// 4: restricted/untrusted sites.
    Untrusted,
    /// Any other custom zone number.
    Other(u32),
}

impl Zone {
    /// Maps a numeric `ZoneId` to a [`Zone`].
    #[must_use]
    pub const fn from_id(id: u32) -> Self {
        match id {
            0 => Self::LocalMachine,
            1 => Self::Intranet,
            2 => Self::Trusted,
            3 => Self::Internet,
            4 => Self::Untrusted,
            n => Self::Other(n),
        }
    }

    /// Numeric `ZoneId` value.
    #[must_use]
    pub const fn id(self) -> u32 {
        match self {
            Self::LocalMachine => 0,
            Self::Intranet => 1,
            Self::Trusted => 2,
            Self::Internet => 3,
            Self::Untrusted => 4,
            Self::Other(n) => n,
        }
    }

    /// Restrictiveness rank (`LocalMachine` 0 .. `Other` 5).
    #[must_use]
    pub const fn strictness(self) -> u8 {
        match self {
            Self::LocalMachine => 0,
            Self::Intranet => 1,
            Self::Trusted => 2,
            Self::Internet => 3,
            Self::Untrusted => 4,
            Self::Other(_) => 5,
        }
    }

    /// Returns whether this zone indicates external/untrusted origin (Internet, Untrusted, or Other).
    #[must_use]
    pub const fn is_external(self) -> bool {
        self.strictness() >= 3
    }
}

crate::impl_display!(Zone => {
    Self::LocalMachine => "local machine (0)";
    Self::Intranet => "intranet (1)";
    Self::Trusted => "trusted (2)";
    Self::Internet => "internet (3)";
    Self::Untrusted => "untrusted (4)";
    Self::Other(n) => "zone {n}";
});

/// Non-fatal anomaly observed while parsing `Zone.Identifier`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MotwWarning {
    /// Stream exceeded [`MAX_ZONE_IDENTIFIER_BYTES`].
    Truncated,
    /// Invalid UTF-8 or UTF-16LE sequences were replaced with U+FFFD.
    InvalidEncoding,
    /// No `[ZoneTransfer]` section was found.
    MissingSection,
    /// `[ZoneTransfer]` contained no `ZoneId` key.
    MissingZoneId,
    /// Non-numeric or out-of-range `ZoneId`/`AppZoneId`.
    InvalidZoneId(String),
    /// Duplicate key within `[ZoneTransfer]` (first value kept).
    DuplicateKey(String),
}

/// Parsed Mark-of-the-Web metadata (untrusted writer claims; use only to restrict).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Motw {
    /// First `ZoneId` value.
    pub zone: Option<Zone>,
    /// Strictest `ZoneId`/`AppZoneId` observed in `[ZoneTransfer]`.
    pub strictest_zone: Option<Zone>,
    /// `HostUrl` value.
    pub host_url: Option<String>,
    /// `ReferrerUrl` value.
    pub referrer_url: Option<String>,
    /// `LastWriterPackageFamilyName` value.
    pub writer_pfn: Option<String>,
    /// First `AppZoneId` value.
    pub app_zone: Option<Zone>,
    /// Non-fatal parsing warnings.
    pub warnings: Vec<MotwWarning>,
}

impl Motw {
    /// Returns whether `zone` or `strictest_zone` claims an external origin.
    #[must_use]
    pub fn claims_external_origin(&self) -> bool {
        self.zone.is_some_and(Zone::is_external)
            || self.strictest_zone.is_some_and(Zone::is_external)
    }
}

fn decode(bytes: &[u8], warnings: &mut Vec<MotwWarning>) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let odd = rest.len() % 2 != 0;
        let mut text = String::from_utf16_lossy(&units);
        if odd {
            text.push(char::REPLACEMENT_CHARACTER);
        }
        if odd || String::from_utf16(&units).is_err() {
            warnings.push(MotwWarning::InvalidEncoding);
        }
        return text;
    }
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    match std::str::from_utf8(body) {
        Ok(s) => s.to_owned(),
        Err(_) => {
            warnings.push(MotwWarning::InvalidEncoding);
            String::from_utf8_lossy(body).into_owned()
        }
    }
}

fn warn(warnings: &mut Vec<MotwWarning>, w: MotwWarning) {
    if warnings.len() < MAX_MOTW_WARNINGS {
        warnings.push(w);
    }
}

fn parse_zone(value: &str, warnings: &mut Vec<MotwWarning>) -> Option<Zone> {
    if !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = value.parse::<u32>()
    {
        return Some(Zone::from_id(n));
    }
    warn(
        warnings,
        MotwWarning::InvalidZoneId(value.chars().take(64).collect()),
    );
    None
}

/// Parses raw `Zone.Identifier` stream bytes into a [`Motw`]; never fails.
#[must_use]
pub fn parse_zone_identifier(bytes: &[u8]) -> Motw {
    let mut motw = Motw::default();
    let (input, truncated) = match bytes.get(..MAX_ZONE_IDENTIFIER_BYTES) {
        Some(head) if bytes.len() > MAX_ZONE_IDENTIFIER_BYTES => {
            motw.warnings.push(MotwWarning::Truncated);
            (head, true)
        }
        _ => (bytes, false),
    };
    let mut text = decode(input, &mut motw.warnings);
    if truncated {
        text.truncate(text.rfind('\n').map_or(0, |i| i + 1));
    }

    let (mut in_section, mut saw_section, mut seen) = (false, false, [false; KNOWN_KEYS.len()]);
    for raw in text.lines() {
        let line = raw.trim_matches(|c: char| c.is_whitespace() || c == '\0');
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            in_section = name.trim().eq_ignore_ascii_case("ZoneTransfer");
            saw_section |= in_section;
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim_matches(|c: char| c.is_whitespace() || c == '\0');
        let Some(slot) = KNOWN_KEYS
            .iter()
            .position(|k| *k == key)
            .and_then(|i| seen.get_mut(i))
        else {
            continue;
        };
        let first = !*slot;
        if *slot
            && !motw
                .warnings
                .iter()
                .any(|w| matches!(w, MotwWarning::DuplicateKey(k) if *k == key))
        {
            warn(&mut motw.warnings, MotwWarning::DuplicateKey(key.clone()));
        }
        *slot = true;
        let text_value = || (!value.is_empty()).then(|| value.to_owned());
        match key.as_str() {
            "zoneid" | "appzoneid" => {
                if let Some(z) = parse_zone(value, &mut motw.warnings) {
                    motw.strictest_zone = Some(match motw.strictest_zone {
                        Some(a) if a.strictness() >= z.strictness() => a,
                        _ => z,
                    });
                    if key == "zoneid" {
                        if motw.zone.is_none() {
                            motw.zone = Some(z);
                        }
                    } else if motw.app_zone.is_none() {
                        motw.app_zone = Some(z);
                    }
                }
            }
            "hosturl" if first => motw.host_url = text_value(),
            "referrerurl" if first => motw.referrer_url = text_value(),
            "lastwriterpackagefamilyname" if first => motw.writer_pfn = text_value(),
            _ => {}
        }
    }
    if !saw_section {
        warn(&mut motw.warnings, MotwWarning::MissingSection);
    } else if !seen.first().copied().unwrap_or(false) {
        warn(&mut motw.warnings, MotwWarning::MissingZoneId);
    }
    motw
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16le_bom(s: &str) -> Vec<u8> {
        let mut out = vec![0xFF, 0xFE];
        out.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        out
    }

    #[test]
    fn valid_downloads_sections_duplicates_and_encodings() {
        let m = parse_zone_identifier(
            b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.org/page\r\nHostUrl=https://example.org/tool.zip\r\n",
        );
        assert_eq!(
            (m.zone, m.strictest_zone),
            (Some(Zone::Internet), Some(Zone::Internet))
        );
        assert_eq!(m.referrer_url.as_deref(), Some("https://example.org/page"));
        assert_eq!(m.host_url.as_deref(), Some("https://example.org/tool.zip"));
        assert!(m.warnings.is_empty() && m.claims_external_origin());

        let m = parse_zone_identifier(b"[ZoneTransfer]\nZoneId=3\nLastWriterPackageFamilyName=Example.App_0a1b2c3d4e5f6\nAppZoneId=4\n");
        assert_eq!(m.writer_pfn.as_deref(), Some("Example.App_0a1b2c3d4e5f6"));
        assert_eq!(
            (m.app_zone, m.strictest_zone),
            (Some(Zone::Untrusted), Some(Zone::Untrusted))
        );

        let m = parse_zone_identifier(b"; comment\n[Other]\nZoneId=4\n[ zonetransfer ]\n  zoneid =  2 \n# x\nHOSTURL= about:internet\n");
        assert_eq!(
            (m.zone, m.strictest_zone, m.host_url.as_deref()),
            (
                Some(Zone::Trusted),
                Some(Zone::Trusted),
                Some("about:internet")
            )
        );

        let m = parse_zone_identifier(b"[ZoneTransfer]\nZoneId=0\nZoneId=3\nZoneId=1\n");
        assert_eq!(
            (m.zone, m.strictest_zone),
            (Some(Zone::LocalMachine), Some(Zone::Internet))
        );
        assert_eq!(m.warnings, vec![MotwWarning::DuplicateKey("zoneid".into())]);
        assert!(m.claims_external_origin());

        // An invalid leading ZoneId/AppZoneId must not suppress a subsequent valid one.
        let m = parse_zone_identifier(
            b"[ZoneTransfer]\nZoneId=bogus\nZoneId=3\nAppZoneId=bad\nAppZoneId=4\n",
        );
        assert_eq!(
            (m.zone, m.app_zone, m.strictest_zone),
            (
                Some(Zone::Internet),
                Some(Zone::Untrusted),
                Some(Zone::Untrusted)
            )
        );
        assert!(m.claims_external_origin());
        assert!(
            m.warnings
                .contains(&MotwWarning::DuplicateKey("zoneid".into()))
        );
        assert!(
            m.warnings
                .contains(&MotwWarning::DuplicateKey("appzoneid".into()))
        );

        let mut u16_bytes = utf16le_bom("[ZoneTransfer]\r\nZoneId=3\r\n");
        assert_eq!(parse_zone_identifier(&u16_bytes).zone, Some(Zone::Internet));
        let u8_bom = [
            b"\xEF\xBB\xBF".as_slice(),
            b"[ZoneTransfer]\r\nZoneId=3\r\n",
        ]
        .concat();
        let m = parse_zone_identifier(&u8_bom);
        assert_eq!(m.zone, Some(Zone::Internet));
        assert!(m.warnings.is_empty());
        u16_bytes.push(0x41);
        assert!(
            parse_zone_identifier(&u16_bytes)
                .warnings
                .contains(&MotwWarning::InvalidEncoding)
        );

        let mut odd_val = utf16le_bom("[ZoneTransfer]\r\nHostUrl=x\r\nZoneId=3");
        odd_val.push(0x41);
        let m = parse_zone_identifier(&odd_val);
        assert_eq!((m.zone, m.host_url.as_deref()), (None, Some("x")));
        assert!(m.warnings.contains(&MotwWarning::InvalidEncoding));
        assert!(
            m.warnings
                .iter()
                .any(|w| matches!(w, MotwWarning::InvalidZoneId(_)))
        );
    }

    #[test]
    fn edge_cases_limits_and_malformed_inputs() {
        let m = parse_zone_identifier(b"[ZoneTransfer]\nZoneId=00000000003\n");
        assert_eq!(m.zone, Some(Zone::Internet));
        assert!(m.warnings.is_empty());
        assert_eq!(
            parse_zone_identifier(b"[ZoneTransfer]\nZoneId=0004294967295\n").zone,
            Some(Zone::Other(u32::MAX))
        );
        assert_eq!(
            parse_zone_identifier(b"[ZoneTransfer]\nZoneId=4294967296\n").zone,
            None
        );

        let mut cut = b"[ZoneTransfer]\n".to_vec();
        cut.extend(std::iter::repeat_n(
            b';',
            MAX_ZONE_IDENTIFIER_BYTES - cut.len() - "ZoneId=1".len() - 1,
        ));
        cut.extend_from_slice(b"\nZoneId=13\n");
        assert_eq!(cut[MAX_ZONE_IDENTIFIER_BYTES - 1], b'1');
        let m = parse_zone_identifier(&cut);
        assert_eq!(m.zone, None);
        assert!(m.warnings.contains(&MotwWarning::Truncated));
        assert_eq!(
            parse_zone_identifier(b"[ZoneTransfer]\nZoneId=13").zone,
            Some(Zone::Other(13))
        );

        assert_eq!(
            parse_zone_identifier(b"").warnings,
            vec![MotwWarning::MissingSection]
        );
        assert!(matches!(
            parse_zone_identifier(b"[ZoneTransfer]\nZoneId=three\nZoneId=-1\n").warnings[0],
            MotwWarning::InvalidZoneId(_)
        ));
        assert!(matches!(
            parse_zone_identifier(b"[ZoneTransfer]\nZoneId=99999999999\n").warnings[0],
            MotwWarning::InvalidZoneId(_)
        ));
        assert!(
            parse_zone_identifier(&[0x5B, 0xFF, 0xFE, 0x00, 0x80])
                .warnings
                .contains(&MotwWarning::InvalidEncoding)
        );
        assert_eq!(
            parse_zone_identifier(b"[ZoneTransfer]\nHostUrl=x\n").warnings,
            vec![MotwWarning::MissingZoneId]
        );

        let custom = parse_zone_identifier(b"[ZoneTransfer]\nZoneId=1000\n");
        assert_eq!(custom.zone, Some(Zone::Other(1000)));
        assert!(custom.claims_external_origin() && Zone::from_id(3).id() == 3);
        let nul = parse_zone_identifier(b"[ZoneTransfer]\r\nZoneId=3\0\0");
        assert_eq!(nul.zone, Some(Zone::Internet));
        assert!(nul.warnings.is_empty());

        let mut flood = String::from("[ZoneTransfer]\n");
        for i in 0..10_000 {
            flood.push_str(&format!("ZoneId=x{i}\nUnknownKey{i}=1\n"));
        }
        assert_eq!(
            parse_zone_identifier(flood.as_bytes()).warnings.len(),
            MAX_MOTW_WARNINGS
        );

        let mut big = b"[ZoneTransfer]\nZoneId=3\n".to_vec();
        big.resize(MAX_ZONE_IDENTIFIER_BYTES + 10, b' ');
        big.extend_from_slice(b"\nZoneId=0\n");
        let m = parse_zone_identifier(&big);
        assert_eq!(m.zone, Some(Zone::Internet));
        assert!(m.warnings.contains(&MotwWarning::Truncated));
    }
}
