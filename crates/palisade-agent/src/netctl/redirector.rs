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

use palisade_policy::netapp::{dest::unc_server, fold_unc};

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

    /// Records `net use Z: \\server\share` in `session`. Ignores targets
    /// that are not share paths.
    pub fn map(&mut self, session: u32, letter: char, target: &str) {
        if let (Some(l), Some(t)) = (drive_letter(letter), fold_unc(target)) {
            self.map.insert((session, l), t);
        }
    }

    /// Records the removal of a mapping.
    pub fn unmap(&mut self, session: u32, letter: char) {
        if let Some(l) = drive_letter(letter) {
            self.map.remove(&(session, l));
        }
    }

    /// The folded UNC path a file path in `session` refers to, if it is on
    /// a share.
    #[must_use]
    pub fn resolve(&self, session: u32, path: &str) -> Option<String> {
        let p = path.trim().replace('/', "\\");
        if p.starts_with("\\\\?\\UNC\\") || p.starts_with("\\??\\UNC\\") {
            return fold_unc(&format!("\\\\{}", &p[8..]));
        }
        if p.starts_with("\\\\") && !p.starts_with("\\\\?\\") && !p.starts_with("\\\\.\\") {
            return fold_unc(&p);
        }
        let lower = p.to_ascii_lowercase();
        for prefix in ["\\device\\mup\\", "\\device\\lanmanredirector\\"] {
            if lower.starts_with(prefix) {
                let rest = &p[prefix.len()..];
                // `;Z:00000000000abcde\server\share`: drop the session prefix.
                let rest = match rest.strip_prefix(';') {
                    Some(r) => r.split_once('\\').map_or("", |(_, tail)| tail),
                    None => rest,
                };
                return fold_unc(&format!("\\\\{rest}"));
            }
        }
        let p = p.strip_prefix("\\\\?\\").unwrap_or(&p);
        let mut chars = p.chars();
        let letter = drive_letter(chars.next()?)?;
        if chars.next()? != ':' {
            return None;
        }
        let target = self.map.get(&(session, letter))?;
        let tail = chars.as_str().trim_start_matches('\\');
        if tail.is_empty() {
            Some(target.clone())
        } else {
            fold_unc(&format!("{target}\\{tail}"))
        }
    }

    /// Forgets a logon session's mappings.
    pub fn session_ended(&mut self, session: u32) {
        self.map.retain(|(s, _), _| *s != session);
    }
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
        let want = "\\\\fileserver\\finance\\q4\\pay.xlsx";
        for p in [
            "Z:\\Q4\\pay.xlsx",
            "z:/q4/pay.xlsx",
            "\\\\?\\Z:\\Q4\\pay.xlsx",
            "\\\\fileserver\\finance\\q4\\pay.xlsx",
            "\\\\?\\UNC\\fileserver\\finance\\q4\\pay.xlsx",
            "\\Device\\Mup\\fileserver\\finance\\q4\\pay.xlsx",
            "\\Device\\Mup\\;Z:000000000001a2b3\\fileserver\\finance\\q4\\pay.xlsx",
            "\\Device\\LanmanRedirector\\;Z:0000000000012345\\fileserver\\finance\\q4\\pay.xlsx",
        ] {
            assert_eq!(m.resolve(1, p).as_deref(), Some(want), "{p}");
        }
        assert_eq!(
            m.resolve(1, "Z:").as_deref(),
            Some("\\\\fileserver\\finance")
        );
        assert_eq!(m.resolve(2, "Z:\\Q4\\pay.xlsx"), None, "other session");
        assert_eq!(m.resolve(1, "C:\\Windows\\x"), None);
        assert_eq!(m.resolve(1, "\\\\.\\pipe\\x"), None);
        assert_eq!(m.resolve(1, "Z:\\..\\..\\x"), None);
        m.unmap(1, 'Z');
        assert_eq!(m.resolve(1, "Z:\\Q4\\pay.xlsx"), None);
        assert_eq!(server_name(want), "fileserver");
    }
}
