//! Share paths as the redirector sees them (#176).
//!
//! SMB runs in kernel mode, so share rules are enforced at the file layer:
//! the driver reports the path the redirector opens. That path may arrive
//! as a UNC path (`\\server\share\x`), as the redirector's device path
//! (`\Device\Mup\server\share\x`, or the older `\Device\LanmanRedirector\…`
//! forms, with an optional `;Z:0000…` session prefix), or, from user mode,
//! through a mapped drive (`Z:\x` after `net use Z: \\server\share`).
//! [`DriveMap`] turns each into the folded UNC path the rules match.

use std::collections::HashMap;

use palisade_policy::netapp::dest::unc_server;

/// Result of resolving a file path against UNC, redirector device, and mapped-drive forms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareResolution {
    /// The path does not target a network share (e.g. a local drive or non-share device).
    NotShare,
    /// The path resolved to a canonical folded UNC path (`\\server\share...`).
    Share(String),
    /// The path entered a share/redirector namespace or mapped drive, but was
    /// malformed (for example empty, containing NUL, or escaping the share root via `..`).
    MalformedShare,
}

/// The drive letters mapped to shares, per logon session.
#[derive(Clone, Debug, Default)]
pub struct DriveMap {
    map: HashMap<(u32, char), String>,
}

impl DriveMap {
    /// No mappings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `net use Z: \\server\share` in `session`. The target is
    /// normalised as direct accesses are, so both forms match the same
    /// rules. Targets that do not name a server and a share are ignored,
    /// and leave any previous mapping in place.
    pub fn map(&mut self, session: u32, letter: char, target: &str) {
        let Some(l) = drive_letter(letter) else {
            return;
        };
        if let ShareResolution::Share(t) = share_path(target)
            && has_share(&t)
        {
            self.map.insert((session, l), t);
        }
    }

    /// Records the removal of a mapping.
    pub fn unmap(&mut self, session: u32, letter: char) {
        if let Some(l) = drive_letter(letter) {
            self.map.remove(&(session, l));
        }
    }

    /// Resolves a file path in `session` to a folded UNC path if it targets a
    /// network share, [`ShareResolution::MalformedShare`] if it entered a share
    /// namespace or mapped drive but could not be safely normalised, or
    /// [`ShareResolution::NotShare`] otherwise.
    #[must_use]
    pub fn resolve(&self, session: u32, path: &str) -> ShareResolution {
        match share_path(path) {
            ShareResolution::NotShare => {}
            resolved => return resolved,
        }
        let p = path.trim().replace('/', "\\");
        let p = strip_drive_prefix(&p);
        let mut chars = p.chars();
        let Some(letter) = chars.next().and_then(drive_letter) else {
            return ShareResolution::NotShare;
        };
        if chars.next() != Some(':') {
            return ShareResolution::NotShare;
        }
        let Some(target) = self.map.get(&(session, letter)) else {
            return ShareResolution::NotShare;
        };
        if p.contains('\0') {
            return ShareResolution::MalformedShare;
        }
        let tail = chars.as_str().trim_start_matches('\\');
        if tail.is_empty() {
            ShareResolution::Share(target.clone())
        } else {
            resolve_relative_tail(target, tail)
        }
    }

    /// Forgets a logon session's mappings.
    pub fn session_ended(&mut self, session: u32) {
        self.map.retain(|(s, _), _| *s != session);
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then_some(&s[prefix.len()..])
}

fn unwrap_globalroot(mut cur: &str) -> &str {
    while let Some(rest) = strip_prefix_ci(cur, "\\\\?\\globalroot")
        .or_else(|| strip_prefix_ci(cur, "\\??\\globalroot"))
        .or_else(|| strip_prefix_ci(cur, "\\\\.\\globalroot"))
        .filter(|r| r.starts_with('\\'))
    {
        cur = rest;
    }
    cur
}

fn strip_drive_prefix(p: &str) -> &str {
    let cur = unwrap_globalroot(p);
    cur.strip_prefix("\\\\?\\")
        .or_else(|| cur.strip_prefix("\\??\\"))
        .or_else(|| cur.strip_prefix("\\\\.\\"))
        .unwrap_or(cur)
}

/// Resolves a share path in any of its direct forms (UNC, `\\?\UNC\`,
/// `\??\UNC\`, `\\.\UNC\`, `\\?\GLOBALROOT\Device\Mup\`, redirector device
/// paths).
fn share_path(path: &str) -> ShareResolution {
    let p = path.trim().replace('/', "\\");
    let cur = unwrap_globalroot(&p);

    for prefix in ["\\\\?\\unc\\", "\\??\\unc\\", "\\\\.\\unc\\"] {
        if let Some(rest) = strip_prefix_ci(cur, prefix) {
            return normalize_unc_rest(rest);
        }
    }

    for prefix in ["\\device\\mup\\", "\\device\\lanmanredirector\\"] {
        if let Some(rest) = strip_prefix_ci(cur, prefix) {
            // Strip all leading `;...\` provider/session prefixes, such as
            // `\Device\Mup\;LanmanRedirector\;Z:00000000000abcde\server\share`.
            let mut rest = rest.trim_start_matches('\\');
            while let Some(after_semi) = rest.strip_prefix(';') {
                let Some((_, tail)) = after_semi.split_once('\\') else {
                    return ShareResolution::MalformedShare;
                };
                rest = tail.trim_start_matches('\\');
            }
            return normalize_unc_rest(rest);
        }
    }

    if cur.starts_with("\\\\") && !cur.starts_with("\\\\?\\") && !cur.starts_with("\\\\.\\") {
        return normalize_unc_rest(&cur[2..]);
    }

    ShareResolution::NotShare
}

fn normalize_unc_rest(rest: &str) -> ShareResolution {
    if rest.contains('\0') {
        return ShareResolution::MalformedShare;
    }
    let mut parts = rest.split('\\').filter(|s| !s.is_empty());
    let Some(server) = parts.next() else {
        return ShareResolution::MalformedShare;
    };
    if matches!(server, "." | "..") {
        return ShareResolution::MalformedShare;
    }
    let Some(share) = parts.next() else {
        return ShareResolution::Share(format!("\\\\{server}").to_lowercase());
    };
    if matches!(share, "." | "..") {
        return ShareResolution::MalformedShare;
    }
    let base = format!("\\\\{server}\\{share}").to_lowercase();
    resolve_segments(&base, parts)
}

fn resolve_relative_tail(base: &str, tail: &str) -> ShareResolution {
    if tail.contains('\0') {
        return ShareResolution::MalformedShare;
    }
    resolve_segments(base, tail.split('\\').filter(|s| !s.is_empty()))
}

fn resolve_segments<'a>(base: &str, segments: impl Iterator<Item = &'a str>) -> ShareResolution {
    let mut stack: Vec<&'a str> = Vec::new();
    for seg in segments {
        match seg {
            "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return ShareResolution::MalformedShare;
                }
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        ShareResolution::Share(base.to_owned())
    } else {
        ShareResolution::Share(format!("{base}\\{}", stack.join("\\")).to_lowercase())
    }
}

/// Whether a folded share path names a share, not just a server.
fn has_share(folded: &str) -> bool {
    folded.trim_start_matches('\\').contains('\\')
}

fn drive_letter(c: char) -> Option<char> {
    c.is_ascii_alphabetic().then(|| c.to_ascii_uppercase())
}

/// The server name of a folded share path, as the connection's name.
#[must_use]
pub fn server_name(folded: &str) -> String {
    unc_server(folded).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_every_form() {
        let mut m = DriveMap::new();
        m.map(1, 'z', "\\\\FileServer\\Finance");
        let want = ShareResolution::Share("\\\\fileserver\\finance\\q4\\pay.xlsx".to_owned());
        for p in [
            "Z:\\Q4\\pay.xlsx",
            "z:/q4/pay.xlsx",
            "\\\\?\\Z:\\Q4\\pay.xlsx",
            "\\??\\Z:\\Q4\\pay.xlsx",
            "\\\\.\\Z:\\Q4\\pay.xlsx",
            "\\\\?\\GLOBALROOT\\??\\Z:\\Q4\\pay.xlsx",
            "Z:\\sub\\..\\Q4\\.\\pay.xlsx",
            "\\\\fileserver\\finance\\q4\\pay.xlsx",
            "\\\\fileserver\\finance\\.\\q4\\pay.xlsx",
            "\\\\fileserver\\finance\\sub\\..\\q4\\pay.xlsx",
            "\\\\?\\UNC\\fileserver\\finance\\q4\\pay.xlsx",
            "\\\\?\\unc\\fileserver\\finance\\q4\\pay.xlsx",
            "\\??\\UNC\\fileserver\\finance\\q4\\pay.xlsx",
            "\\??\\unc\\fileserver\\finance\\q4\\pay.xlsx",
            "\\\\.\\UNC\\fileserver\\finance\\q4\\pay.xlsx",
            "\\\\.\\unc\\fileserver\\finance\\q4\\pay.xlsx",
            "\\\\?\\GLOBALROOT\\Device\\Mup\\fileserver\\finance\\q4\\pay.xlsx",
            "\\\\?\\globalroot\\device\\mup\\;LanmanRedirector\\;Z:000000000001a2b3\\fileserver\\finance\\q4\\pay.xlsx",
            "\\Device\\Mup\\fileserver\\finance\\q4\\pay.xlsx",
            "\\Device\\Mup\\;Z:000000000001a2b3\\fileserver\\finance\\q4\\pay.xlsx",
            "\\Device\\Mup\\;LanmanRedirector\\;Z:000000000001a2b3\\fileserver\\finance\\q4\\pay.xlsx",
            "\\Device\\LanmanRedirector\\;Z:0000000000012345\\fileserver\\finance\\q4\\pay.xlsx",
            "\\Device\\LanmanRedirector\\;LanmanRedirector\\;Z:0000000000012345\\fileserver\\finance\\q4\\pay.xlsx",
        ] {
            assert_eq!(m.resolve(1, p), want, "{p}");
        }
        assert_eq!(
            m.resolve(1, "Z:"),
            ShareResolution::Share("\\\\fileserver\\finance".to_owned())
        );
        assert_eq!(
            m.resolve(2, "Z:\\Q4\\pay.xlsx"),
            ShareResolution::NotShare,
            "other session"
        );
        assert_eq!(m.resolve(1, "C:\\Windows\\x"), ShareResolution::NotShare);
        assert_eq!(
            m.resolve(1, "\\\\?\\C:\\Windows\\x"),
            ShareResolution::NotShare
        );
        assert_eq!(
            m.resolve(1, "\\??\\C:\\Windows\\x"),
            ShareResolution::NotShare
        );
        assert_eq!(m.resolve(1, "\\\\.\\pipe\\x"), ShareResolution::NotShare);
        assert_eq!(
            m.resolve(1, "\\\\?\\GLOBALROOT\\Device\\HarddiskVolume1\\Windows\\x"),
            ShareResolution::NotShare
        );
        for malformed in [
            "Z:\\..\\..\\x",
            "\\\\fileserver\\finance\\..\\other\\pay.xlsx",
            "\\\\fileserver\\finance\\q4\\..\\..\\other",
            "\\\\?\\UNC\\",
            "\\\\?\\unc\\fileserver\\..\\x",
            "\\Device\\Mup\\;LanmanRedirector",
            "\\Device\\Mup\\;LanmanRedirector\\",
            "\\\\?\\GLOBALROOT\\Device\\Mup\\fileserver\\finance\\..\\x",
        ] {
            assert_eq!(
                m.resolve(1, malformed),
                ShareResolution::MalformedShare,
                "{malformed}"
            );
        }
        m.unmap(1, 'Z');
        assert_eq!(m.resolve(1, "Z:\\Q4\\pay.xlsx"), ShareResolution::NotShare);
        assert_eq!(
            server_name("\\\\fileserver\\finance\\q4\\pay.xlsx"),
            "fileserver"
        );
    }

    #[test]
    fn mapping_targets_are_normalised_and_checked() {
        let mut m = DriveMap::new();
        for target in [
            "\\\\?\\UNC\\FileServer\\Finance",
            "\\\\?\\unc\\FileServer\\Finance",
            "\\??\\UNC\\fileserver\\finance\\",
            "\\\\.\\unc\\fileserver\\finance",
            "\\Device\\Mup\\fileserver\\finance",
            "\\Device\\Mup\\;LanmanRedirector\\;Z:000000000001a2b3\\fileserver\\finance",
            "\\\\?\\GLOBALROOT\\Device\\Mup\\fileserver\\finance",
        ] {
            m.map(1, 'y', target);
            assert_eq!(
                m.resolve(1, "Y:\\x"),
                ShareResolution::Share("\\\\fileserver\\finance\\x".to_owned()),
                "{target}"
            );
        }
        for bad in ["\\\\fileserver", "\\\\?\\UNC\\fileserver", "D:\\data", ""] {
            m.map(1, 'y', bad);
            assert_eq!(
                m.resolve(1, "Y:"),
                ShareResolution::Share("\\\\fileserver\\finance".to_owned()),
                "{bad}"
            );
        }
        m.map(1, '1', "\\\\fs\\share");
        assert_eq!(m.resolve(1, "1:\\x"), ShareResolution::NotShare);
    }
}
