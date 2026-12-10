//! Port specifications: single ports, ranges, comma lists and named
//! presets (#176).

/// The named presets and their ports.
pub const PRESETS: &[(&str, &[u16])] = &[
    ("web", &[80, 443]),
    ("ftp", &[20, 21]),
    ("smb", &[445, 139]),
    ("rdp", &[3389]),
    ("winrm", &[5985, 5986]),
    ("ssh", &[22]),
];

/// Most items in one port list.
pub const MAX_ITEMS: usize = 256;

/// A set of ports, as inclusive ranges, sorted and merged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortSet(Vec<(u16, u16)>);

impl PortSet {
    /// Every port.
    #[must_use]
    pub fn all() -> Self {
        Self(vec![(0, u16::MAX)])
    }

    /// Parses `443`, `1000-2000`, `80, 443`, presets such as `web`, or a
    /// mix of these.
    ///
    /// # Errors
    ///
    /// Returns why the text is not a port list.
    pub fn parse(s: &str) -> Result<Self, String> {
        let mut ranges = Vec::new();
        let items: Vec<&str> = s.split(',').map(str::trim).collect();
        if items.len() > MAX_ITEMS {
            return Err(format!("more than {MAX_ITEMS} port items"));
        }
        for item in items {
            if item.is_empty() {
                return Err("empty port item".to_owned());
            }
            if let Some((_, ports)) = PRESETS
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(item))
            {
                ranges.extend(ports.iter().map(|p| (*p, *p)));
                continue;
            }
            let (a, b) = match item.split_once('-') {
                Some((a, b)) => (port(a.trim())?, port(b.trim())?),
                None => {
                    let p = port(item)?;
                    (p, p)
                }
            };
            if b < a {
                return Err(format!("`{item}`: the end is below the start"));
            }
            ranges.push((a, b));
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
        for (a, b) in ranges {
            match merged.last_mut() {
                Some(last) if u32::from(a) <= u32::from(last.1) + 1 => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        Ok(Self(merged))
    }

    /// Whether the set contains `port`.
    #[must_use]
    pub fn contains(&self, port: u16) -> bool {
        self.0.iter().any(|(a, b)| *a <= port && port <= *b)
    }

    /// The merged ranges.
    #[must_use]
    pub fn ranges(&self) -> &[(u16, u16)] {
        &self.0
    }
}

fn port(s: &str) -> Result<u16, String> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("`{s}` is not a port or preset"));
    }
    s.parse::<u16>()
        .map_err(|_| format!("`{s}` is not a port (0 to 65535)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn singles_ranges_lists_and_presets() {
        let p = PortSet::parse("web, 8000-8010,22").unwrap();
        assert!(p.contains(80) && p.contains(443) && p.contains(8005) && p.contains(22));
        assert!(!p.contains(21) && !p.contains(8011));
        let ftp = PortSet::parse("FTP").unwrap();
        assert_eq!(ftp.ranges(), &[(20, 21)]);
        for (name, ports) in PRESETS {
            let set = PortSet::parse(name).unwrap();
            assert!(ports.iter().all(|p| set.contains(*p)), "{name}");
        }
        assert_eq!(PortSet::parse("1-5,3-9,10").unwrap().ranges(), &[(1, 10)]);
        assert!(PortSet::all().contains(0) && PortSet::all().contains(65535));
    }

    #[test]
    fn rejects_bad_lists() {
        for bad in ["", "80,", "65536", "9-1", "http", "1-", "-5", "80 443"] {
            assert!(PortSet::parse(bad).is_err(), "{bad}");
        }
        let too_many = vec!["1"; MAX_ITEMS + 1].join(",");
        assert!(PortSet::parse(&too_many).is_err());
    }
}
