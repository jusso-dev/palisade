//! Reparse point buffer parser (#54): symlinks, junctions, mount points, app exec aliases.

#![forbid(unsafe_code)]

use palisade_core::bytes::{u16_le, u32_le};

/// Maximum OS reparse data buffer size (`MAXIMUM_REPARSE_DATA_BUFFER_SIZE`, 16 KiB).
pub const MAX_REPARSE_BYTES: usize = 16 * 1024;
/// `IO_REPARSE_TAG_MOUNT_POINT`.
pub const TAG_MOUNT_POINT: u32 = 0xA000_0003;
/// `IO_REPARSE_TAG_SYMLINK`.
pub const TAG_SYMLINK: u32 = 0xA000_000C;
/// `IO_REPARSE_TAG_DEDUP`.
pub const TAG_DEDUP: u32 = 0x8000_0013;
/// `IO_REPARSE_TAG_APPEXECLINK`.
pub const TAG_APPEXECLINK: u32 = 0x8000_001B;
/// `IO_REPARSE_TAG_CLOUD` base tag (variants differ in bits 12..=15).
pub const TAG_CLOUD: u32 = 0x9000_001A;

const CLOUD_MASK: u32 = 0x0000_F000;
const NAME_SURROGATE: u32 = 0x2000_0000;
const SYMLINK_FLAG_RELATIVE: u32 = 1;
const MAX_ALIAS_UNITS: usize = 32_767;

/// Reparse point classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReparseKind {
    /// Symbolic link.
    Symlink,
    /// Directory junction.
    Junction,
    /// Volume mount point.
    MountPoint,
    /// Packaged app execution alias.
    AppExecLink,
    /// Cloud-files placeholder.
    CloudPlaceholder,
    /// Deduplicated file.
    Dedup,
    /// Any other raw tag.
    Other(u32),
}

impl ReparseKind {
    /// Classifies a raw tag (`TAG_MOUNT_POINT` starts as `Junction` until target inspection).
    #[must_use]
    pub const fn from_tag(tag: u32) -> Self {
        match tag {
            TAG_SYMLINK => Self::Symlink,
            TAG_MOUNT_POINT => Self::Junction,
            TAG_APPEXECLINK => Self::AppExecLink,
            TAG_DEDUP => Self::Dedup,
            t if t & !CLOUD_MASK == TAG_CLOUD => Self::CloudPlaceholder,
            t => Self::Other(t),
        }
    }
}

/// Target of a symbolic link, junction, or volume mount point.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LinkTarget {
    /// Substitute name followed by the OS (NT form or relative symlink path).
    pub substitute_name: String,
    /// User-facing display name (untrusted).
    pub print_name: String,
    /// True for a relative symbolic link.
    pub relative: bool,
}

/// Unverified fields of an `IO_REPARSE_TAG_APPEXECLINK` alias.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AppExecLink {
    /// Structure version reported by the alias.
    pub version: u32,
    /// Claimed package family name (unverified).
    pub package_family_name: String,
    /// Claimed app user model ID (unverified).
    pub app_user_model_id: String,
    /// Claimed target executable path (unverified).
    pub target_path: String,
    /// Any trailing strings beyond the first three.
    pub extra: Vec<String>,
}

/// Parsed reparse target, where applicable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReparseTarget {
    /// Symbolic link, junction, or mount point target.
    Link(LinkTarget),
    /// App execution alias target.
    AppExecLink(AppExecLink),
}

/// Parsed reparse point (`tag`, `kind`, and optional `target`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReparsePoint {
    /// Raw reparse tag.
    pub tag: u32,
    /// Classified kind.
    pub kind: ReparseKind,
    /// Parsed target for supported kinds.
    pub target: Option<ReparseTarget>,
}

impl ReparsePoint {
    /// Returns whether the tag has the name-surrogate bit set.
    #[must_use]
    pub const fn is_name_surrogate(&self) -> bool {
        self.tag & NAME_SURROGATE != 0
    }

    /// Returns the app execution alias payload, if present.
    #[must_use]
    pub fn app_exec_link(&self) -> Option<&AppExecLink> {
        match &self.target {
            Some(ReparseTarget::AppExecLink(a)) => Some(a),
            _ => None,
        }
    }

    /// Returns the link target payload, if present.
    #[must_use]
    pub fn link_target(&self) -> Option<&LinkTarget> {
        match &self.target {
            Some(ReparseTarget::Link(l)) => Some(l),
            _ => None,
        }
    }
}

/// Error returned while parsing a reparse data buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReparseError {
    /// Buffer shorter than header or stated length.
    Truncated,
    /// Buffer exceeds [`MAX_REPARSE_BYTES`].
    TooLong,
    /// Invalid or out-of-bounds name offset/length.
    BadName,
    /// Invalid UTF-16 or embedded NUL.
    BadString,
}

crate::impl_display_error!(ReparseError => {
    Self::Truncated => "reparse data is truncated";
    Self::TooLong => "reparse data is too long";
    Self::BadName => "reparse data has a bad name offset or length";
    Self::BadString => "reparse data holds a malformed string";
});

fn utf16(bytes: &[u8]) -> Result<String, ReparseError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(ReparseError::BadName);
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let s = String::from_utf16(&units).map_err(|_| ReparseError::BadString)?;
    (!s.contains('\0'))
        .then_some(s)
        .ok_or(ReparseError::BadString)
}

fn name_at(data: &[u8], base: usize, offset: u16, len: u16) -> Result<String, ReparseError> {
    let start = base
        .checked_add(usize::from(offset))
        .ok_or(ReparseError::BadName)?;
    let end = start
        .checked_add(usize::from(len))
        .ok_or(ReparseError::BadName)?;
    utf16(data.get(start..end).ok_or(ReparseError::BadName)?)
}

fn is_volume_target(substitute: &str) -> bool {
    let rest = substitute
        .strip_prefix(r"\??\")
        .unwrap_or(substitute)
        .trim_end_matches('\\');
    let Some(prefix) = rest.get(..6) else {
        return false;
    };
    prefix.eq_ignore_ascii_case("Volume")
        && rest
            .get(6..)
            .is_some_and(|braced| palisade_core::Guid::parse_braced(braced).is_ok())
}

fn alias_strings(data: &[u8]) -> Result<Vec<String>, ReparseError> {
    if !data.len().is_multiple_of(2) {
        return Err(ReparseError::BadString);
    }
    let (mut out, mut current) = (Vec::new(), Vec::new());
    for c in data.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(*c);
        if u == 0 {
            out.push(String::from_utf16(&current).map_err(|_| ReparseError::BadString)?);
            current.clear();
        } else {
            if current.len() >= MAX_ALIAS_UNITS {
                return Err(ReparseError::BadString);
            }
            current.push(u);
        }
    }
    if !current.is_empty() {
        return Err(ReparseError::BadString);
    }
    Ok(out)
}

/// Parses an `FSCTL_GET_REPARSE_POINT` buffer into a [`ReparsePoint`].
pub fn parse_reparse_point(bytes: &[u8]) -> Result<ReparsePoint, ReparseError> {
    if bytes.len() > MAX_REPARSE_BYTES {
        return Err(ReparseError::TooLong);
    }
    let tag = u32_le(bytes, 0).ok_or(ReparseError::Truncated)?;
    let len = usize::from(u16_le(bytes, 4).ok_or(ReparseError::Truncated)?);
    let data = bytes
        .get(8..8_usize.saturating_add(len))
        .ok_or(ReparseError::Truncated)?;
    let mut kind = ReparseKind::from_tag(tag);
    let target = match tag {
        TAG_SYMLINK | TAG_MOUNT_POINT => {
            let f = |at| u16_le(data, at).ok_or(ReparseError::Truncated);
            let (sub_off, sub_len, print_off, print_len) = (f(0)?, f(2)?, f(4)?, f(6)?);
            let (base, relative) = if tag == TAG_SYMLINK {
                (
                    12,
                    u32_le(data, 8).ok_or(ReparseError::Truncated)? & SYMLINK_FLAG_RELATIVE != 0,
                )
            } else {
                (8, false)
            };
            let substitute_name = name_at(data, base, sub_off, sub_len)?;
            let print_name = name_at(data, base, print_off, print_len)?;
            if tag == TAG_MOUNT_POINT && is_volume_target(&substitute_name) {
                kind = ReparseKind::MountPoint;
            }
            Some(ReparseTarget::Link(LinkTarget {
                substitute_name,
                print_name,
                relative,
            }))
        }
        TAG_APPEXECLINK => {
            let version = u32_le(data, 0).ok_or(ReparseError::Truncated)?;
            let mut it = alias_strings(data.get(4..).unwrap_or_default())?.into_iter();
            match (it.next(), it.next(), it.next()) {
                (Some(package_family_name), Some(app_user_model_id), Some(target_path)) => {
                    Some(ReparseTarget::AppExecLink(AppExecLink {
                        version,
                        package_family_name,
                        app_user_model_id,
                        target_path,
                        extra: it.collect(),
                    }))
                }
                _ => None,
            }
        }
        _ => None,
    };
    Ok(ReparsePoint { tag, kind, target })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn link_buffer(tag: u32, sub: &str, print: &str, flags: Option<u32>) -> Vec<u8> {
        let (s, p) = (units(sub), units(print));
        let mut data = Vec::new();
        for v in [
            0_u16,
            u16::try_from(s.len()).unwrap(),
            u16::try_from(s.len() + 2).unwrap(),
            u16::try_from(p.len()).unwrap(),
        ] {
            data.extend_from_slice(&v.to_le_bytes());
        }
        if let Some(f) = flags {
            data.extend_from_slice(&f.to_le_bytes());
        }
        data.extend_from_slice(&s);
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(&p);
        data.extend_from_slice(&[0, 0]);
        [
            &tag.to_le_bytes()[..],
            &u16::try_from(data.len()).unwrap().to_le_bytes(),
            &[0, 0],
            &data,
        ]
        .concat()
    }

    fn alias_buffer(strings: &[&str]) -> Vec<u8> {
        let mut data = 3_u32.to_le_bytes().to_vec();
        for s in strings {
            data.extend(units(s));
            data.extend_from_slice(&[0, 0]);
        }
        [
            &TAG_APPEXECLINK.to_le_bytes()[..],
            &u16::try_from(data.len()).unwrap().to_le_bytes(),
            &[0, 0],
            &data,
        ]
        .concat()
    }

    #[test]
    fn valid_reparse_types() {
        let r = parse_reparse_point(&link_buffer(
            TAG_SYMLINK,
            r"\??\C:\target\a.exe",
            r"C:\target\a.exe",
            Some(0),
        ))
        .unwrap();
        assert_eq!(r.kind, ReparseKind::Symlink);
        assert!(r.is_name_surrogate());
        let t = r.link_target().unwrap();
        assert_eq!(
            (
                t.substitute_name.as_str(),
                t.print_name.as_str(),
                t.relative
            ),
            (r"\??\C:\target\a.exe", r"C:\target\a.exe", false)
        );
        assert!(
            parse_reparse_point(&link_buffer(TAG_SYMLINK, r"..\b.exe", r"..\b.exe", Some(1)))
                .unwrap()
                .link_target()
                .unwrap()
                .relative
        );

        let r = parse_reparse_point(&link_buffer(
            TAG_MOUNT_POINT,
            r"\??\C:\Program Files\App",
            "",
            None,
        ))
        .unwrap();
        assert_eq!(
            (r.kind, r.link_target().unwrap().substitute_name.as_str()),
            (ReparseKind::Junction, r"\??\C:\Program Files\App")
        );
        assert_eq!(
            parse_reparse_point(&link_buffer(
                TAG_MOUNT_POINT,
                r"\??\Volume{01234567-89ab-cdef-0123-456789abcdef}\",
                "",
                None
            ))
            .unwrap()
            .kind,
            ReparseKind::MountPoint
        );
        assert_eq!(
            parse_reparse_point(&link_buffer(
                TAG_MOUNT_POINT,
                r"\??\C:\Volume{x}\",
                "",
                None
            ))
            .unwrap()
            .kind,
            ReparseKind::Junction
        );
        // Empty or non-GUID Volume{...} targets must remain junctions, not mount points.
        for non_guid in [r"\??\Volume{}\", r"\??\Volume{not-a-guid}\"] {
            assert_eq!(
                parse_reparse_point(&link_buffer(TAG_MOUNT_POINT, non_guid, "", None))
                    .unwrap()
                    .kind,
                ReparseKind::Junction,
                "{non_guid}"
            );
        }

        let r = parse_reparse_point(&alias_buffer(&[
            "Example.App_8wekyb3d8bbwe",
            "Example.App_8wekyb3d8bbwe!App",
            r"C:\Program Files\WindowsApps\Example.App_1.0.0.0_x64__8wekyb3d8bbwe\app.exe",
            "0",
        ]))
        .unwrap();
        assert_eq!(r.kind, ReparseKind::AppExecLink);
        assert!(!r.is_name_surrogate());
        let a = r.app_exec_link().unwrap();
        assert_eq!(
            (
                a.version,
                a.package_family_name.as_str(),
                a.app_user_model_id.as_str()
            ),
            (
                3,
                "Example.App_8wekyb3d8bbwe",
                "Example.App_8wekyb3d8bbwe!App"
            )
        );
        assert!(a.target_path.ends_with(r"\app.exe") && a.extra == ["0"]);
        let short = parse_reparse_point(&alias_buffer(&["a", "b"])).unwrap();
        assert_eq!((short.kind, short.target), (ReparseKind::AppExecLink, None));

        for (tag, kind) in [
            (TAG_CLOUD, ReparseKind::CloudPlaceholder),
            (0x9000_101A, ReparseKind::CloudPlaceholder),
            (0x9000_F01A, ReparseKind::CloudPlaceholder),
            (TAG_DEDUP, ReparseKind::Dedup),
            (0x8000_0017, ReparseKind::Other(0x8000_0017)),
        ] {
            let b = [&tag.to_le_bytes()[..], &[4, 0, 0, 0, 1, 2, 3, 4]].concat();
            let r = parse_reparse_point(&b).unwrap();
            assert_eq!((r.kind, r.target), (kind, None), "{tag:#x}");
        }
    }

    #[test]
    fn malformed_and_truncated_buffers() {
        assert_eq!(parse_reparse_point(&[]), Err(ReparseError::Truncated));
        assert_eq!(parse_reparse_point(&[0; 7]), Err(ReparseError::Truncated));
        assert_eq!(
            parse_reparse_point(&vec![0; MAX_REPARSE_BYTES + 1]),
            Err(ReparseError::TooLong)
        );
        let mut b = link_buffer(TAG_SYMLINK, "a", "b", Some(0));
        b[4] = 0xFF;
        assert_eq!(parse_reparse_point(&b), Err(ReparseError::Truncated));
        let mut b = link_buffer(TAG_SYMLINK, "a", "b", Some(0));
        b[8] = 0xF0;
        assert_eq!(parse_reparse_point(&b), Err(ReparseError::BadName));
        let mut b = link_buffer(TAG_SYMLINK, "ab", "b", Some(0));
        b[10] = 3;
        assert_eq!(parse_reparse_point(&b), Err(ReparseError::BadName));
        assert_eq!(
            parse_reparse_point(&link_buffer(TAG_MOUNT_POINT, "a\0b", "", None)),
            Err(ReparseError::BadString)
        );
        let mut b = alias_buffer(&["a", "b", "c"]);
        let at = b.len() - 4;
        b[at..at + 2].copy_from_slice(&0xD800_u16.to_le_bytes());
        assert_eq!(parse_reparse_point(&b), Err(ReparseError::BadString));

        // Unterminated trailing UTF-16 string and odd byte length in AppExecLink must fail.
        let mut unterminated = alias_buffer(&["a", "b", "c"]);
        unterminated.truncate(unterminated.len() - 2);
        let new_len = u16::try_from(unterminated.len() - 8).unwrap();
        unterminated[4..6].copy_from_slice(&new_len.to_le_bytes());
        assert_eq!(
            parse_reparse_point(&unterminated),
            Err(ReparseError::BadString)
        );

        let mut odd_alias = alias_buffer(&["a", "b", "c"]);
        odd_alias.push(0x41);
        let odd_len = u16::try_from(odd_alias.len() - 8).unwrap();
        odd_alias[4..6].copy_from_slice(&odd_len.to_le_bytes());
        assert_eq!(
            parse_reparse_point(&odd_alias),
            Err(ReparseError::BadString)
        );

        for full in [
            link_buffer(TAG_SYMLINK, r"\??\C:\x", r"C:\x", Some(0)),
            link_buffer(TAG_SYMLINK, r"..\x", r"..\x", Some(1)),
            link_buffer(TAG_MOUNT_POINT, r"\??\C:\Program Files\App", "", None),
            link_buffer(
                TAG_MOUNT_POINT,
                r"\??\Volume{01234567-89ab-cdef-0123-456789abcdef}\",
                "",
                None,
            ),
            alias_buffer(&[
                "Example.App_8wekyb3d8bbwe",
                "Example.App_8wekyb3d8bbwe!App",
                r"C:\Program Files\WindowsApps\Example\app.exe",
                "0",
            ]),
        ] {
            assert!(parse_reparse_point(&full).is_ok());
            for n in 0..full.len() {
                assert!(
                    parse_reparse_point(&full[..n]).is_err(),
                    "{n} of {}",
                    full.len()
                );
            }
        }
    }
}
