//! Performance exclusions (#65, `exclusions.*`): typed, scoped and
//! audited, and never a way around a decision.
//!
//! | Kind | What it narrows |
//! |---|---|
//! | [`ExclusionKind::Inventory`] | Paths the inventory and consistency scans do not visit. |
//! | [`ExclusionKind::HashSkip`] | Large data paths whose files are classified by extension only. A file whose extension is executable content is still hashed. |
//! | [`ExclusionKind::Monitoring`] | Processes whose own raw `process.created` telemetry event is omitted after execution evaluation. |
//!
//! **No exclusion bypasses a decision (M1).** The kinds above are the only
//! ones, and each is consulted only by background work. Every process
//! start, image load and script the enforcement path sees is evaluated,
//! including those of a process under a monitoring exclusion. Enforcement
//! exclusions belong to the exception register (E09), not here; a kind
//! this module does not know is rejected ([`ExclusionError::UnknownKind`]),
//! never ignored.
//!
//! **Validation** ([`Exclusion::validate`]) refuses an exclusion that is
//! not accountable or that would blind the agent to what matters most:
//!
//! - it needs an `owner`, a `reason` and an `expires_at` no more than a
//!   year after `created_at`, and in the future when it is checked;
//! - a pattern is an absolute path prefix (or, for monitoring, an image
//!   path or a `sha256:` hash), matched case-insensitively on whole
//!   components; no wildcards in the volume or the first folder, and none
//!   at all in a prefix;
//! - it may not cover, contain or equal a protected location: the agent's
//!   own install and data folders, the Windows folder (`System32`,
//!   `SysWOW64`, drivers and the rest), the program folders' roots, the
//!   whole of a volume, or the user-writable locations malware runs from
//!   (`Users`, `ProgramData`, `Temp`). A prefix inside a program folder
//!   (`C:\Program Files\Db\Data`) is fine; the folder itself is not.
//!
//! A weakening of visibility is never silent: [`Exclusion::audit_line`]
//! is the record the console and the change history show.

use std::fmt;

use palisade_fileid::fsctx::fold_case;

/// The kinds of performance exclusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExclusionKind {
    /// Not visited by background scans.
    Inventory,
    /// Classified by extension only.
    HashSkip,
    /// Child activity and image loads not identity-resolved for events.
    Monitoring,
}

impl ExclusionKind {
    /// Reads a kind's policy name. Anything else, including any kind that
    /// would bypass a decision, is an error.
    ///
    /// # Errors
    ///
    /// [`ExclusionError::UnknownKind`] for any other name.
    pub fn parse(name: &str) -> Result<Self, ExclusionError> {
        match name {
            "inventory_exclusions" => Ok(Self::Inventory),
            "hash_skip_paths" => Ok(Self::HashSkip),
            "monitoring_exclusions" => Ok(Self::Monitoring),
            _ => Err(ExclusionError::UnknownKind),
        }
    }

    /// The policy name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inventory => "inventory_exclusions",
            Self::HashSkip => "hash_skip_paths",
            Self::Monitoring => "monitoring_exclusions",
        }
    }
}

/// One exclusion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exclusion {
    /// What it narrows.
    pub kind: ExclusionKind,
    /// An absolute path prefix, or for monitoring an image path or
    /// `sha256:<64 hex>`.
    pub pattern: String,
    /// Who is accountable for it.
    pub owner: String,
    /// Why.
    pub reason: String,
    /// When it was made, in seconds since the epoch.
    pub created_at: i64,
    /// When it lapses, in seconds since the epoch.
    pub expires_at: i64,
}

/// The longest an exclusion may last: a year.
pub const MAX_LIFETIME_SECS: i64 = 366 * 86_400;

/// Why an exclusion was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExclusionError {
    /// A kind this module does not know: possibly one that would bypass a
    /// decision, which M1 never allows.
    UnknownKind,
    /// No owner.
    OwnerRequired,
    /// No reason.
    ReasonRequired,
    /// `expires_at` is not after `created_at`, or more than a year later.
    BadLifetime,
    /// It has already lapsed.
    Expired,
    /// The pattern is not an absolute path (or hash) this kind accepts.
    BadPattern(&'static str),
    /// It covers, contains or equals a protected location.
    Protected(String),
}

impl fmt::Display for ExclusionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKind => f.write_str(
                "unknown exclusion kind; performance exclusions never cover execution decisions",
            ),
            Self::OwnerRequired => f.write_str("an exclusion needs an owner"),
            Self::ReasonRequired => f.write_str("an exclusion needs a reason"),
            Self::BadLifetime => {
                f.write_str("an exclusion must expire after it is made, within a year")
            }
            Self::Expired => f.write_str("the exclusion has expired"),
            Self::BadPattern(why) => write!(f, "bad pattern: {why}"),
            Self::Protected(p) => write!(f, "the pattern overlaps the protected location {p}"),
        }
    }
}

impl std::error::Error for ExclusionError {}

/// Where the agent lives and which OS folders are protected, as absolute
/// Win32 paths. The agent's are from its install; the OS ones from the
/// environment (`SystemRoot`, `ProgramFiles`, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected {
    /// Folders no exclusion may overlap at all: the agent's own, the
    /// Windows folder.
    pub never: Vec<String>,
    /// Folders an exclusion may be inside of, but not equal or contain:
    /// program folders, `ProgramData`, user profiles, temporary folders.
    pub roots: Vec<String>,
}

impl Protected {
    /// The locations on a standard install, with the system drive
    /// `drive` (such as `C:`), and the agent installed under
    /// `Program Files\Palisade` with its data under `ProgramData\Palisade`.
    #[must_use]
    pub fn standard(drive: &str) -> Self {
        let d = drive.trim_end_matches('\\');
        Self {
            never: vec![
                format!(r"{d}\Program Files\Palisade"),
                format!(r"{d}\ProgramData\Palisade"),
                format!(r"{d}\Windows"),
            ],
            roots: vec![
                format!(r"{d}\Program Files"),
                format!(r"{d}\Program Files (x86)"),
                format!(r"{d}\ProgramData"),
                format!(r"{d}\Users"),
                format!(r"{d}\Temp"),
            ],
        }
    }

    /// The locations of the running system: the standard set for the
    /// system drive, plus the agent's actual folders when they are
    /// elsewhere. Unknown values fall back to `C:`, which can only add
    /// protection.
    #[must_use]
    pub fn current(agent_dirs: &[String]) -> Self {
        let drive = std::env::var("SystemDrive")
            .ok()
            .filter(|d| d.len() == 2 && d.ends_with(':'))
            .unwrap_or_else(|| "C:".to_owned());
        let mut p = Self::standard(&drive);
        p.never.extend(agent_dirs.iter().cloned());
        if drive != "C:" {
            // A copy on C: costs nothing and covers a moved system drive.
            let c = Self::standard("C:");
            p.never.extend(c.never);
            p.roots.extend(c.roots);
        }
        p
    }
}

/// `path` folded, with `/` as `\` and no trailing separator.
fn norm(path: &str) -> String {
    fold_case(&path.replace('/', "\\"))
        .trim_end_matches('\\')
        .to_owned()
}

/// Whether `inner` is `outer` or inside it, on whole components.
fn within(inner: &str, outer: &str) -> bool {
    inner == outer
        || inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('\\'))
}

fn is_sha256(p: &str) -> bool {
    p.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

const fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

impl Exclusion {
    /// Checks the exclusion at `now` against `protected`. See the module
    /// documentation.
    ///
    /// # Errors
    ///
    /// The first [`ExclusionError`] found.
    pub fn validate(&self, protected: &Protected, now: i64) -> Result<(), ExclusionError> {
        if self.owner.trim().is_empty() {
            return Err(ExclusionError::OwnerRequired);
        }
        if self.reason.trim().is_empty() {
            return Err(ExclusionError::ReasonRequired);
        }
        let life = self.expires_at.saturating_sub(self.created_at);
        if life <= 0 || life > MAX_LIFETIME_SECS {
            return Err(ExclusionError::BadLifetime);
        }
        if self.expires_at <= now {
            return Err(ExclusionError::Expired);
        }
        if self.kind == ExclusionKind::Monitoring && is_sha256(&self.pattern) {
            return Ok(());
        }
        if self
            .pattern
            .chars()
            .any(|c| c.is_control() || is_bidi_control(c))
        {
            return Err(ExclusionError::BadPattern(
                "must not contain control or bidirectional formatting characters",
            ));
        }
        let raw = self.pattern.replace('/', "\\");
        let rb = raw.as_bytes();
        let has_drive = rb.len() >= 2 && rb[0].is_ascii_alphabetic() && rb[1] == b':';
        if has_drive && rb.len() == 3 && rb[2] == b'\\' {
            // A whole volume (`C:\`).
            return Err(ExclusionError::Protected(self.pattern.clone()));
        }
        if !has_drive || rb.get(2) != Some(&b'\\') {
            return Err(ExclusionError::BadPattern(
                "an absolute path on a drive, such as D:\\Data\\Builds",
            ));
        }
        if raw.contains(['*', '?', '<', '>', '"', '|']) {
            return Err(ExclusionError::BadPattern("no wildcards"));
        }
        let rest: Vec<&str> = raw[3..].split('\\').collect();
        let last = rest.len().saturating_sub(1);
        for (i, c) in rest.iter().enumerate() {
            if c.is_empty() && i != last {
                return Err(ExclusionError::BadPattern(
                    "must not contain an empty component (`\\\\`)",
                ));
            }
            if matches!(*c, "." | "..") {
                return Err(ExclusionError::BadPattern("no . or .. components"));
            }
            if c.ends_with(['.', ' ']) {
                return Err(ExclusionError::BadPattern(
                    "a component must not end with `.` or a space",
                ));
            }
            if c.contains(':') {
                return Err(ExclusionError::BadPattern(
                    "`:` is only allowed after the drive letter",
                ));
            }
        }
        let p = norm(&self.pattern);
        // A whole volume, or anything one folder deep, is too broad.
        if p.split('\\').count() < 3 {
            return Err(ExclusionError::Protected(self.pattern.clone()));
        }
        for never in &protected.never {
            let n = norm(never);
            if within(&p, &n) || within(&n, &p) {
                return Err(ExclusionError::Protected(never.clone()));
            }
        }
        for root in &protected.roots {
            let r = norm(root);
            // Inside a root (but not the root itself) is allowed.
            if within(&r, &p) {
                return Err(ExclusionError::Protected(root.clone()));
            }
        }
        Ok(())
    }

    /// Whether this exclusion covers `path`, at `now`. A lapsed exclusion
    /// covers nothing.
    #[must_use]
    pub fn covers(&self, path: &str, now: i64) -> bool {
        now < self.expires_at && within(&norm(path), &norm(&self.pattern))
    }

    /// The audit record of the exclusion: what it weakens, who owns it,
    /// why and until when.
    #[must_use]
    pub fn audit_line(&self) -> String {
        let weakens = match self.kind {
            ExclusionKind::Inventory => "inventory visibility",
            ExclusionKind::HashSkip => "content hashing of non-executable files",
            ExclusionKind::Monitoring => "raw process-start event telemetry",
        };
        format!(
            "{} {} weakens {weakens}; owner {}; reason {}; expires {}",
            self.kind.as_str(),
            self.pattern,
            self.owner,
            self.reason,
            self.expires_at
        )
    }
}

/// A validated set of exclusions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Exclusions {
    items: Vec<Exclusion>,
}

impl Exclusions {
    /// The exclusions in `items` that validate at `now`, and the refused
    /// ones with why. A refused exclusion is dropped, never half-applied.
    #[must_use]
    pub fn build(
        items: Vec<Exclusion>,
        protected: &Protected,
        now: i64,
    ) -> (Self, Vec<(Exclusion, ExclusionError)>) {
        let mut ok = Vec::new();
        let mut refused = Vec::new();
        for e in items {
            match e.validate(protected, now) {
                Ok(()) => {
                    tracing::warn!(audit = %e.audit_line(), "performance exclusion in force");
                    ok.push(e);
                }
                Err(err) => {
                    tracing::error!(pattern = %e.pattern, error = %err, "performance exclusion refused");
                    refused.push((e, err));
                }
            }
        }
        (Self { items: ok }, refused)
    }

    /// The inventory path prefixes in force at `now`, to add to the
    /// scan's `exclude_paths`.
    #[must_use]
    pub fn inventory_paths(&self, now: i64) -> Vec<String> {
        self.items
            .iter()
            .filter(|e| e.kind == ExclusionKind::Inventory && now < e.expires_at)
            .map(|e| e.pattern.clone())
            .collect()
    }

    /// Whether `path` may skip hashing at `now`. `executable` is whether
    /// its extension is executable content: such a file is always hashed.
    #[must_use]
    pub fn skip_hash(&self, path: &str, executable: bool, now: i64) -> bool {
        !executable
            && self
                .items
                .iter()
                .any(|e| e.kind == ExclusionKind::HashSkip && e.covers(path, now))
    }

    /// Whether any active monitoring exclusion at `now` matches by `sha256:`.
    #[must_use]
    pub fn has_sha256_monitoring_exclusion(&self, now: i64) -> bool {
        self.items.iter().any(|e| {
            e.kind == ExclusionKind::Monitoring && now < e.expires_at && is_sha256(&e.pattern)
        })
    }

    /// Whether raw `process.created` telemetry emission for a process with this
    /// image path or SHA-256 is suppressed at `now`. Never consulted by
    /// enforcement: every process start, child process, image load, and script
    /// is still evaluated and tracked.
    #[must_use]
    pub fn skip_monitoring(&self, image: &str, sha256: Option<&str>, now: i64) -> bool {
        self.items.iter().any(|e| {
            e.kind == ExclusionKind::Monitoring
                && now < e.expires_at
                && if is_sha256(&e.pattern) {
                    sha256.is_some_and(|h| {
                        e.pattern
                            .strip_prefix("sha256:")
                            .is_some_and(|p| p.eq_ignore_ascii_case(h))
                    })
                } else {
                    e.covers(image, now)
                }
        })
    }
}

/// Converts the policy's `exclusions.*` lists into candidate [`Exclusion`]
/// items for [`Exclusions::build`] (#446).
///
/// Entries without an explicit `created_at` fall back to `generated_at`
/// (the bundle's generation time in seconds) or `now`. Entries whose
/// `owner` was stripped into the bundle's `metadata_digest` receive
/// `"policy-bundle"` as their local accountability tag.
#[must_use]
pub fn from_policy(
    policy: &palisade_policy::model::Policy,
    generated_at: Option<i64>,
    now: i64,
) -> Vec<Exclusion> {
    let default_created = generated_at.unwrap_or(now);
    let ex = &policy.exclusions;
    let mut out = Vec::with_capacity(
        ex.inventory_exclusions.len() + ex.hash_skip_paths.len() + ex.monitoring_exclusions.len(),
    );
    for (kind, src) in [
        (ExclusionKind::Inventory, ex.inventory_exclusions.as_slice()),
        (ExclusionKind::HashSkip, ex.hash_skip_paths.as_slice()),
        (
            ExclusionKind::Monitoring,
            ex.monitoring_exclusions.as_slice(),
        ),
    ] {
        for e in src {
            out.push(Exclusion {
                kind,
                pattern: e.pattern.clone(),
                owner: if e.owner.is_empty() {
                    "policy-bundle".to_owned()
                } else {
                    e.owner.clone()
                },
                reason: e.reason.clone(),
                created_at: e.created_at.map_or(default_created, |t| t.0),
                expires_at: e.expires_at.0,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn ex(kind: ExclusionKind, pattern: &str) -> Exclusion {
        Exclusion {
            kind,
            pattern: pattern.to_owned(),
            owner: "dba-team".to_owned(),
            reason: "database temp files".to_owned(),
            created_at: NOW - 60,
            expires_at: NOW + 30 * 86_400,
        }
    }

    fn check(pattern: &str) -> Result<(), ExclusionError> {
        ex(ExclusionKind::Inventory, pattern).validate(&Protected::standard("C:"), NOW)
    }

    #[test]
    fn kinds_are_closed_and_none_bypasses_a_decision() {
        for k in [
            ExclusionKind::Inventory,
            ExclusionKind::HashSkip,
            ExclusionKind::Monitoring,
        ] {
            assert_eq!(ExclusionKind::parse(k.as_str()), Ok(k));
        }
        for name in [
            "execution_exclusions",
            "enforcement",
            "process_exclusions",
            "",
        ] {
            assert_eq!(ExclusionKind::parse(name), Err(ExclusionError::UnknownKind));
        }
        assert!(
            ExclusionError::UnknownKind
                .to_string()
                .contains("execution decisions")
        );
    }

    #[test]
    fn the_agent_and_protected_os_paths_cannot_be_excluded() {
        for p in [
            r"C:\Program Files\Palisade",
            r"c:\program files\palisade\bin",
            r"C:\ProgramData\Palisade\spool",
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\WINDOWS\System32\drivers",
            r"C:\Windows\SysWOW64\x",
            // Containing a protected or root location.
            r"C:\Program Files",
            r"C:\ProgramData",
            r"C:\Users",
            r"C:\Temp",
            // Too broad.
            r"C:\",
            r"C:\Data",
            r"D:\Builds",
        ] {
            assert!(matches!(check(p), Err(ExclusionError::Protected(_))), "{p}");
        }
        // Inside a program folder or a data volume: fine.
        for p in [
            r"C:\Program Files\Db\Data",
            r"D:\Builds\obj",
            r"C:\ProgramData\Db\Temp",
            r"C:\Users\svc\AppData\Local\Cache",
        ] {
            assert_eq!(check(p), Ok(()), "{p}");
        }
        // An agent installed elsewhere is protected too.
        let p = Protected::current(&[r"E:\Agent\Palisade".to_owned()]);
        let e = ex(ExclusionKind::Inventory, r"E:\Agent\Palisade\cache");
        assert!(matches!(
            e.validate(&p, NOW),
            Err(ExclusionError::Protected(_))
        ));
        assert!(p.never.iter().any(|n| n.ends_with(r"\Windows")));
    }

    #[test]
    fn patterns_are_absolute_without_wildcards() {
        for p in [
            r"Data\x",
            r"\\server\share\x",
            r"C:relative\x",
            r"C:\Data\*\x",
            r"C:\Data\..\Windows\x",
            r"C:\a\.\b",
        ] {
            assert!(
                matches!(check(p), Err(ExclusionError::BadPattern(_))),
                "{p}"
            );
        }
        // Forward slashes are read as separators.
        assert_eq!(check("D:/Builds/obj"), Ok(()));
        // A hash pattern only for monitoring.
        let hash = format!("sha256:{}", "a".repeat(64));
        assert!(matches!(check(&hash), Err(ExclusionError::BadPattern(_))));
        assert_eq!(
            ex(ExclusionKind::Monitoring, &hash).validate(&Protected::standard("C:"), NOW),
            Ok(())
        );
    }

    #[test]
    fn an_exclusion_is_accountable_and_expires() {
        let p = Protected::standard("C:");
        let base = ex(ExclusionKind::HashSkip, r"D:\Media\Raw");
        type Case = (fn(&mut Exclusion), ExclusionError);
        let cases: [Case; 5] = [
            (|e| e.owner = " ".into(), ExclusionError::OwnerRequired),
            (|e| e.reason = String::new(), ExclusionError::ReasonRequired),
            (|e| e.expires_at = e.created_at, ExclusionError::BadLifetime),
            (
                |e| e.expires_at = e.created_at + MAX_LIFETIME_SECS + 1,
                ExclusionError::BadLifetime,
            ),
            (
                |e| {
                    e.created_at = NOW - 100;
                    e.expires_at = NOW;
                },
                ExclusionError::Expired,
            ),
        ];
        for (change, want) in cases {
            let mut e = base.clone();
            change(&mut e);
            assert_eq!(e.validate(&p, NOW), Err(want.clone()));
            assert!(!want.to_string().is_empty());
        }
        assert!(base.audit_line().contains("weakens content hashing"));
        assert!(base.audit_line().contains("dba-team"));
        assert!(
            ExclusionError::Protected("x".into())
                .to_string()
                .contains('x')
        );
        assert!(ExclusionError::BadPattern("y").to_string().contains('y'));
    }

    #[test]
    fn the_set_keeps_valid_exclusions_and_applies_them_by_kind() {
        let hash = "B".repeat(64);
        let (set, refused) = Exclusions::build(
            vec![
                ex(ExclusionKind::Inventory, r"D:\Builds\obj"),
                ex(ExclusionKind::Inventory, r"C:\Windows\Temp"),
                ex(ExclusionKind::HashSkip, r"D:\Media"),
                ex(ExclusionKind::HashSkip, r"D:\Media\Raw"),
                ex(
                    ExclusionKind::Monitoring,
                    r"C:\Program Files\Build\msbuild.exe",
                ),
                ex(ExclusionKind::Monitoring, &format!("sha256:{hash}")),
            ],
            &Protected::standard("C:"),
            NOW,
        );
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert_eq!(set.inventory_paths(NOW), [r"D:\Builds\obj"]);
        assert!(set.inventory_paths(NOW + 31 * 86_400).is_empty(), "lapsed");
        // Hash skipping never applies to executable content.
        assert!(set.skip_hash(r"d:\media\raw\clip.mov", false, NOW));
        assert!(!set.skip_hash(r"D:\Media\Raw\setup.exe", true, NOW));
        assert!(!set.skip_hash(r"D:\Mediax\clip.mov", false, NOW));
        assert!(!set.skip_hash(r"D:\Media\Raw\clip.mov", false, NOW + 31 * 86_400));
        // Monitoring by image path or hash.
        assert!(set.skip_monitoring(r"c:\program files\build\MSBUILD.EXE", None, NOW));
        assert!(set.skip_monitoring(r"C:\x\other.exe", Some(&hash.to_lowercase()), NOW));
        assert!(!set.skip_monitoring(r"C:\x\other.exe", Some(&"c".repeat(64)), NOW));
        assert!(!set.skip_monitoring(r"C:\x\other.exe", None, NOW));
        assert!(!set.skip_monitoring(
            r"C:\Program Files\Build\msbuild.exe",
            None,
            NOW + 31 * 86_400
        ));
        assert_eq!(
            Exclusions::default().inventory_paths(NOW),
            Vec::<String>::new()
        );
    }

    #[test]
    fn non_canonical_and_control_char_exclusion_bypasses_are_rejected() {
        for bad in [
            r"C:\\Windows",
            r"D:\\Data",
            r"D:\Builds\\obj",
            r"D:\Builds\obj\\",
            r"C:\Windows.\",
            r"C:\Windows.\System32",
            r"C:\Windows \System32",
            r"D:\Builds\obj ",
            r"D:\Builds\obj.",
            r"C:\Windows:foo\bar",
            r"D:\Builds\obj:ads",
            "D:\\Builds\\obj\0",
            "D:\\Builds\\obj\n",
            "D:\\Builds\\\u{202e}obj",
            "D:\\Builds\\\u{200f}obj",
            "D:\\Builds\\\u{061c}obj",
            "D:\\Builds\\\u{2066}obj",
        ] {
            assert!(
                matches!(check(bad), Err(ExclusionError::BadPattern(_))),
                "{bad:?}"
            );
        }
        // Single trailing separator on a valid multi-level path remains allowed.
        assert_eq!(check(r"D:\Builds\obj\"), Ok(()));
    }
}
