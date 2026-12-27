//! The `registry` section of a containment profile (#174).
//!
//! # Key names
//!
//! Patterns and reported keys are both converted to the kernel's form
//! before they are compared:
//!
//! | Written | Kernel form |
//! |---|---|
//! | `HKLM\`, `HKEY_LOCAL_MACHINE\`, `HKLM-64\` | `\REGISTRY\MACHINE\` |
//! | `HKLM-32\SOFTWARE\x` | `\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\x` |
//! | `HKCU\`, `HKEY_CURRENT_USER\` | `\REGISTRY\USER\<acting user's SID>\` |
//! | `HKU\<sid>\`, `HKEY_USERS\<sid>\` | `\REGISTRY\USER\<sid>\` |
//! | `HKCR\x` | `\REGISTRY\MACHINE\SOFTWARE\Classes\x` and `\REGISTRY\USER\<sid>_Classes\x` |
//! | `...\CurrentControlSet\...` | `...\ControlSet00N\...`, with N the active set |
//!
//! A pattern under `HKLM\SOFTWARE` (no view) also matches the 32-bit
//! view, so an autostart rule cannot be avoided by a 32-bit process. A
//! pattern with `HKLM-64\` matches only the native view. A reported key
//! with `CurrentControlSet` is rewritten to the active set, and a pattern
//! with it matches both, so either spelling of either matches.
//!
//! # Stance
//!
//! Writes (`create_key`, `set_value`, `delete_*`, `set_security`,
//! `rename`) are denied unless an exception allows them
//! (`deny_all_except`). Reads are allowed unless an exception denies them.
//! Precedence between exceptions is as for files: most specific, then deny,
//! then list order.
//!
//! Only monitored keys are evaluated, unless `monitor_all` is set. The
//! defaults ([`default_monitored_keys`]) are the autostart and persistence
//! locations and Palisade's own keys.

use palisade_core::Mode;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::env::Environment;
use super::file::ExceptionAction;
use super::glob::{Glob, fold};
use super::os_ids::DEFAULT_MONITORED_KEYS;
use super::{AccessDecision, Actor, MatchedBy, Section, Verdict, critical_exempt};

/// The accesses a registry exception covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RegistryAccess {
    /// Opening, enumerating and reading.
    Read,
    /// Every write.
    Write,
    /// Creating a key.
    CreateKey,
    /// Deleting a key.
    DeleteKey,
    /// Deleting a value.
    DeleteValue,
    /// Writing a value.
    SetValue,
    /// Changing a key's security descriptor.
    SetSecurity,
    /// Renaming a key.
    Rename,
    /// Everything.
    Any,
}

/// One registry operation, as the registry callback sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RegistryOperation {
    /// Open a key, or query or enumerate its values or subkeys.
    Read,
    /// Create a key (an open that creates).
    CreateKey,
    /// Delete a key.
    DeleteKey,
    /// Write a value.
    SetValue,
    /// Delete a value.
    DeleteValue,
    /// Change the key's security descriptor.
    SetSecurity,
    /// Rename the key.
    Rename,
}

impl RegistryOperation {
    /// Whether the operation changes the registry.
    #[must_use]
    pub const fn is_write(self) -> bool {
        !matches!(self, Self::Read)
    }

    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::CreateKey => "create_key",
            Self::DeleteKey => "delete_key",
            Self::SetValue => "set_value",
            Self::DeleteValue => "delete_value",
            Self::SetSecurity => "set_security",
            Self::Rename => "rename",
        }
    }
}

impl RegistryAccess {
    /// Whether an exception with this access applies to `op`.
    #[must_use]
    pub const fn covers(self, op: RegistryOperation) -> bool {
        use RegistryOperation as O;
        match self {
            Self::Any => true,
            Self::Read => matches!(op, O::Read),
            Self::Write => op.is_write(),
            Self::CreateKey => matches!(op, O::CreateKey),
            Self::DeleteKey => matches!(op, O::DeleteKey),
            Self::DeleteValue => matches!(op, O::DeleteValue),
            Self::SetValue => matches!(op, O::SetValue),
            Self::SetSecurity => matches!(op, O::SetSecurity),
            Self::Rename => matches!(op, O::Rename),
        }
    }
}

const fn yes() -> bool {
    true
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if signature"
)]
fn is_true(b: &bool) -> bool {
    *b
}

/// One registry exception.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistryException {
    /// Allow or deny.
    pub action: ExceptionAction,
    /// What the exception covers.
    pub access: RegistryAccess,
    /// The key pattern (see the [module docs](self)).
    pub key_pattern: String,
    /// A value-name pattern. Without one, every value of the key, and
    /// operations on the key itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_pattern: Option<String>,
    /// Whether the pattern also covers every subkey.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub include_subkeys: bool,
}

impl RegistryException {
    /// An exception with no value pattern that covers subkeys.
    #[must_use]
    pub fn new(action: ExceptionAction, access: RegistryAccess, key_pattern: &str) -> Self {
        Self {
            action,
            access,
            key_pattern: key_pattern.to_owned(),
            value_pattern: None,
            include_subkeys: true,
        }
    }
}

/// One monitored registry location.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MonitoredKey {
    /// The key pattern.
    pub key_pattern: String,
    /// Only this value name (pattern).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_pattern: Option<String>,
    /// Subkeys too.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub include_subkeys: bool,
}

/// The default monitored keys: autostart and persistence locations, and
/// Palisade's own configuration.
#[must_use]
pub fn default_monitored_keys() -> Vec<MonitoredKey> {
    DEFAULT_MONITORED_KEYS
        .iter()
        .map(|(k, v, sub)| MonitoredKey {
            key_pattern: (*k).to_owned(),
            value_pattern: v.map(str::to_owned),
            include_subkeys: *sub,
        })
        .collect()
}

/// The `registry` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistrySection {
    /// The exceptions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<RegistryException>,
    /// Evaluate every registry operation, not just monitored keys.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub monitor_all: bool,
    /// Image path patterns of known-good writers whose registry operations
    /// are not evaluated or reported, to cut event volume.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_processes: Vec<String>,
}

/// Why a key pattern is invalid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The pattern is empty.
    Empty,
    /// The root is not one of the aliases.
    UnknownRoot,
    /// `HKU\` without a SID or a wildcard for it.
    MissingSid,
    /// `HKU\<x>` where `x` is not a SID or a wildcard.
    InvalidSid,
    /// `HKCU\` (or `HKCR\` per-user) with no acting user SID.
    NoUser,
}

/// Whether `s` is a SID (`S-1-...`).
#[must_use]
pub fn is_sid(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("S-1-").or_else(|| s.strip_prefix("s-1-")) else {
        return false;
    };
    let rest = rest.strip_suffix("_Classes").unwrap_or(rest);
    !rest.is_empty()
        && rest
            .split('-')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

const MACHINE: &str = r"\REGISTRY\MACHINE";
const USER: &str = r"\REGISTRY\USER";

/// Strips `prefix` (ASCII case-insensitive) when what follows is empty or
/// a separator, returning the rest without the separator.
fn strip_root<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let rest = &s[prefix.len()..];
    if rest.is_empty() {
        Some("")
    } else {
        rest.strip_prefix('\\')
    }
}

fn join(root: &str, rest: &str) -> String {
    if rest.is_empty() {
        root.to_owned()
    } else {
        format!("{root}\\{rest}")
    }
}

/// The 32-bit view of `rest` under `HKLM`: `SOFTWARE\x` becomes
/// `SOFTWARE\WOW6432Node\x`. Other branches are shared between views.
fn wow64(rest: &str) -> Option<String> {
    let tail = strip_root(rest, "SOFTWARE")?;
    if strip_root(tail, "WOW6432Node").is_some() {
        return None;
    }
    Some(join(r"SOFTWARE\WOW6432Node", tail))
}

/// Collapses consecutive backslashes (`\\` -> `\`) in a registry key path.
fn collapse_backslashes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_sep = false;
    for ch in s.chars() {
        if ch == '\\' {
            if !prev_sep {
                out.push(ch);
            }
            prev_sep = true;
        } else {
            out.push(ch);
            prev_sep = false;
        }
    }
    out
}

/// Converts a key name or pattern to its kernel spellings, unfolded.
///
/// `sid` is the acting user's SID for `HKCU`. `for_pattern` adds the
/// 32-bit view of an un-viewed `HKLM\SOFTWARE` pattern, the `_Classes`
/// hive spelling of `HKCU\Software\Classes`, and the per-user half of
/// `HKCR`.
///
/// # Errors
///
/// An empty name, an unknown root, a bad `HKU` SID, or `HKCU` with no SID.
pub fn kernel_forms(
    key: &str,
    sid: Option<&str>,
    for_pattern: bool,
) -> Result<Vec<String>, KeyError> {
    let collapsed = collapse_backslashes(key.trim());
    let key = collapsed.trim_end_matches('\\');
    if key.is_empty() {
        return Err(KeyError::Empty);
    }
    if let Some(rest) = strip_root(key, MACHINE) {
        let mut out = vec![join(MACHINE, rest)];
        if for_pattern && let Some(w) = wow64(rest) {
            out.push(join(MACHINE, &w));
        }
        return Ok(out);
    }
    if let Some(rest) = strip_root(key, USER) {
        return Ok(vec![join(USER, rest)]);
    }
    for alias in ["HKLM-64", "HKEY_LOCAL_MACHINE-64"] {
        if let Some(rest) = strip_root(key, alias) {
            return Ok(vec![join(MACHINE, rest)]);
        }
    }
    for alias in ["HKLM-32", "HKEY_LOCAL_MACHINE-32"] {
        if let Some(rest) = strip_root(key, alias) {
            return Ok(vec![join(
                MACHINE,
                &wow64(rest).unwrap_or_else(|| rest.to_owned()),
            )]);
        }
    }
    for alias in ["HKLM", "HKEY_LOCAL_MACHINE"] {
        if let Some(rest) = strip_root(key, alias) {
            let mut out = vec![join(MACHINE, rest)];
            if for_pattern && let Some(w) = wow64(rest) {
                out.push(join(MACHINE, &w));
            }
            return Ok(out);
        }
    }
    for alias in ["HKCU", "HKEY_CURRENT_USER"] {
        if let Some(rest) = strip_root(key, alias) {
            let sid = sid.ok_or(KeyError::NoUser)?;
            let mut out = vec![join(&format!(r"{USER}\{sid}"), rest)];
            if for_pattern && let Some(classes_tail) = strip_root(rest, r"Software\Classes") {
                out.push(join(&format!(r"{USER}\{sid}_Classes"), classes_tail));
            }
            return Ok(out);
        }
    }
    for alias in ["HKU", "HKEY_USERS"] {
        if let Some(rest) = strip_root(key, alias) {
            let (first, tail) = rest.split_once('\\').unwrap_or((rest, ""));
            if first.is_empty() {
                return Err(KeyError::MissingSid);
            }
            let wildcard = first.contains(['*', '?']);
            if !wildcard && !is_sid(first) && !first.eq_ignore_ascii_case(".DEFAULT") {
                return Err(KeyError::InvalidSid);
            }
            return Ok(vec![join(&format!(r"{USER}\{first}"), tail)]);
        }
    }
    for alias in ["HKCR", "HKEY_CLASSES_ROOT"] {
        if let Some(rest) = strip_root(key, alias) {
            let mut out = vec![join(&format!(r"{MACHINE}\SOFTWARE\Classes"), rest)];
            if for_pattern && let Some(w) = wow64(&join(r"SOFTWARE\Classes", rest)) {
                out.push(join(MACHINE, &w));
            }
            match sid {
                Some(sid) => out.push(join(&format!(r"{USER}\{sid}_Classes"), rest)),
                None if for_pattern => {}
                None => return Err(KeyError::NoUser),
            }
            return Ok(out);
        }
    }
    Err(KeyError::UnknownRoot)
}

/// Replaces a `CurrentControlSet` component (folded) with the active set.
fn resolve_control_set(folded: &str, n: u8) -> String {
    let needle = r"\SYSTEM\CURRENTCONTROLSET";
    match folded.find(needle) {
        Some(i)
            if folded[i + needle.len()..].is_empty()
                || folded[i + needle.len()..].starts_with('\\') =>
        {
            format!(
                r"{}\SYSTEM\CONTROLSET{n:03}{}",
                &folded[..i],
                &folded[i + needle.len()..]
            )
        }
        _ => folded.to_owned(),
    }
}

/// A key pattern compiled for one environment.
struct CompiledKey {
    globs: Vec<Glob>,
    sub: Vec<Glob>,
    value: Option<Glob>,
}

impl CompiledKey {
    fn new(
        pattern: &str,
        value: Option<&str>,
        include_subkeys: bool,
        sid: Option<&str>,
        current_control_set: u8,
    ) -> Result<Self, KeyError> {
        let forms = kernel_forms(pattern, sid, true)?;
        let mut folded = Vec::new();
        for f in forms {
            let f = fold(&f);
            let resolved = resolve_control_set(&f, current_control_set);
            if resolved != f {
                folded.push(resolved);
            }
            folded.push(f);
        }
        Ok(Self {
            sub: if include_subkeys {
                folded
                    .iter()
                    .map(|p| Glob::new(&format!("{p}\\**")))
                    .collect()
            } else {
                Vec::new()
            },
            globs: folded.iter().map(|p| Glob::new(p)).collect(),
            value: value.map(|v| Glob::new(&fold(v))),
        })
    }

    /// The specificity of the best match of `key` (folded, kernel form)
    /// and `value` (folded), if any. A value pattern needs a value.
    fn best_match(&self, key: &str, value: Option<&str>) -> Option<usize> {
        let value_spec = match (&self.value, value) {
            (None, _) => 0,
            (Some(g), Some(v)) if g.matches(v) => g.specificity() + 1,
            (Some(_), _) => return None,
        };
        let key: Vec<char> = key.chars().collect();
        self.globs
            .iter()
            .chain(&self.sub)
            .filter(|g| g.matches_chars(&key))
            .map(|g| g.specificity() + value_spec)
            .max()
    }
}

/// One registry operation to decide.
#[derive(Clone, Debug)]
pub struct RegistryRequest {
    /// The contained process.
    pub actor: Actor,
    /// The operation.
    pub operation: RegistryOperation,
    /// The key, in any spelling (`\REGISTRY\...` from the callback).
    pub key: String,
    /// The value name, for value operations. `""` is the default value.
    pub value: Option<String>,
}

fn normalise_key_with_sid(key: &str, sid: Option<&str>, current_control_set: u8) -> Option<String> {
    let forms = kernel_forms(key, sid, false).ok()?;
    let first = forms.into_iter().next()?;
    Some(resolve_control_set(&fold(&first), current_control_set))
}

/// The kernel form of a reported key, folded, with `CurrentControlSet`
/// resolved. `None` if the key cannot be read.
#[must_use]
pub fn normalise_key(key: &str, env: &Environment) -> Option<String> {
    normalise_key_with_sid(key, env.user_sid.as_deref(), env.current_control_set)
}

impl RegistrySection {
    fn best(
        &self,
        key: &str,
        value: Option<&str>,
        op: RegistryOperation,
        sid: Option<&str>,
        current_control_set: u8,
    ) -> Option<(usize, ExceptionAction)> {
        let mut best: Option<(usize, bool, usize, ExceptionAction)> = None;
        for (i, ex) in self.exceptions.iter().enumerate() {
            if !ex.access.covers(op) {
                continue;
            }
            // Fail closed when the acting user SID is unknown: Deny exceptions
            // fall back to `HKU\*` while Allow exceptions require a known SID.
            let ex_sid = match ex.action {
                ExceptionAction::Deny => sid.or(Some("*")),
                ExceptionAction::Allow => sid,
            };
            let Ok(c) = CompiledKey::new(
                &ex.key_pattern,
                ex.value_pattern.as_deref(),
                ex.include_subkeys,
                ex_sid,
                current_control_set,
            ) else {
                continue;
            };
            let Some(spec) = c.best_match(key, value) else {
                continue;
            };
            let deny = ex.action == ExceptionAction::Deny;
            if best.is_none_or(|(_, bd, bs, _)| (spec, deny) > (bs, bd)) {
                best = Some((i, deny, spec, ex.action));
            }
        }
        best.map(|(i, _, _, a)| (i, a))
    }

    fn is_excluded(&self, actor: &Actor) -> bool {
        let image = fold(&actor.image_path);
        self.excluded_processes.iter().any(|p| {
            let p = fold(p);
            if p.contains('\\') {
                Glob::new(&p).matches(&image)
            } else {
                let name = image.rsplit('\\').next().unwrap_or(&image);
                Glob::new(&p).matches(name)
            }
        })
    }

    /// Decides `req` in enforce mode against the `monitored` keys.
    #[must_use]
    pub fn evaluate(
        &self,
        req: &RegistryRequest,
        monitored: &[MonitoredKey],
        env: &Environment,
    ) -> AccessDecision {
        let effective_sid = req.actor.user_sid.as_deref().or(env.user_sid.as_deref());
        let key = normalise_key_with_sid(&req.key, effective_sid, env.current_control_set)
            .or_else(|| normalise_key_with_sid(&req.key, Some("*"), env.current_control_set))
            .unwrap_or_else(|| fold(&collapse_backslashes(&req.key)));
        let value = req.value.as_deref().map(fold);
        let token = req.operation.as_str();
        let requested = vec![token.to_owned()];
        if req.actor.is_critical(env) {
            return critical_exempt(Section::Registry, token, key, requested, None);
        }
        let mut decision = AccessDecision {
            section: Section::Registry,
            operation: token.to_owned(),
            resource: key.clone(),
            secondary: req.value.clone(),
            requested,
            denied: None,
            requested_access: None,
            granted_access: None,
            verdict: Verdict::Allow,
            matched: MatchedBy::NotMonitored,
            mode: Mode::Enforce,
        };
        if self.is_excluded(&req.actor) {
            decision.matched = MatchedBy::Excluded;
            return decision;
        }
        let monitor_sid = effective_sid.or(Some("*"));
        let in_monitored = self.monitor_all
            || monitored.iter().any(|m| {
                CompiledKey::new(
                    &m.key_pattern,
                    m.value_pattern.as_deref(),
                    m.include_subkeys,
                    monitor_sid,
                    env.current_control_set,
                )
                .is_ok_and(|c| {
                    // A key operation on a monitored value's key is monitored.
                    c.best_match(&key, value.as_deref()).is_some()
                        || (value.is_none()
                            && CompiledKey { value: None, ..c }
                                .best_match(&key, None)
                                .is_some())
                })
            });
        if !in_monitored {
            return decision;
        }
        let (action, by) = match self.best(
            &key,
            value.as_deref(),
            req.operation,
            effective_sid,
            env.current_control_set,
        ) {
            Some((i, a)) => (a, MatchedBy::Exception(i)),
            None if req.operation.is_write() => (ExceptionAction::Deny, MatchedBy::Default),
            None => (ExceptionAction::Allow, MatchedBy::Default),
        };
        decision.matched = by;
        if action == ExceptionAction::Deny {
            decision.verdict = Verdict::Deny;
            decision.denied = Some(token.to_owned());
        }
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::super::os_ids::{HKCU_RUN, NT_BRANCH, SHELL_BRANCH};
    use super::*;

    const SID: &str = "S-1-5-21-1-2-3-1001";

    fn env() -> Environment {
        let mut env = Environment::for_user("alice", SID);
        env.current_control_set = 2;
        env
    }

    fn req(op: RegistryOperation, key: &str, value: Option<&str>) -> RegistryRequest {
        RegistryRequest {
            actor: Actor::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            operation: op,
            key: key.to_owned(),
            value: value.map(str::to_owned),
        }
    }

    fn decide(s: &RegistrySection, r: &RegistryRequest) -> AccessDecision {
        s.evaluate(r, &default_monitored_keys(), &env())
    }

    #[test]
    fn root_aliases() {
        let f = |k| kernel_forms(k, Some(SID), false).unwrap();
        assert_eq!(f(r"HKLM\SOFTWARE\x"), vec![r"\REGISTRY\MACHINE\SOFTWARE\x"]);
        assert_eq!(
            f(r"HKEY_CURRENT_USER\Software"),
            vec![format!(r"\REGISTRY\USER\{SID}\Software")]
        );
        assert_eq!(
            f(r"HKU\S-1-5-18\x"),
            vec![r"\REGISTRY\USER\S-1-5-18\x".to_owned()]
        );
        assert_eq!(
            f(r"HKLM-32\SOFTWARE\x"),
            vec![r"\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\x"]
        );
        assert_eq!(
            f(r"HKLM-64\SOFTWARE\x"),
            vec![r"\REGISTRY\MACHINE\SOFTWARE\x"]
        );
        assert_eq!(
            f(r"HKCR\.txt"),
            vec![
                r"\REGISTRY\MACHINE\SOFTWARE\Classes\.txt".to_owned(),
                format!(r"\REGISTRY\USER\{SID}_Classes\.txt")
            ]
        );
        assert_eq!(
            kernel_forms(r"HKLM\SOFTWARE\x", None, true).unwrap(),
            vec![
                r"\REGISTRY\MACHINE\SOFTWARE\x",
                r"\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\x"
            ]
        );
        assert_eq!(
            kernel_forms(r"HKX\a", None, false),
            Err(KeyError::UnknownRoot)
        );
        assert_eq!(
            kernel_forms(r"HKU\bob\a", None, false),
            Err(KeyError::InvalidSid)
        );
        assert_eq!(kernel_forms(r"HKU", None, false), Err(KeyError::MissingSid));
        assert_eq!(kernel_forms(r"HKCU\a", None, false), Err(KeyError::NoUser));
        assert!(kernel_forms(r"HKU\*\Software", None, true).is_ok());
    }

    #[test]
    fn current_control_set_both_ways() {
        let mut s = RegistrySection::default();
        s.exceptions.push(RegistryException::new(
            ExceptionAction::Allow,
            RegistryAccess::SetValue,
            r"HKLM\SYSTEM\CurrentControlSet\Services\MySvc",
        ));
        for k in [
            r"HKLM\SYSTEM\CurrentControlSet\Services\MySvc",
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet002\Services\MySvc",
        ] {
            let d = decide(&s, &req(RegistryOperation::SetValue, k, Some("Start")));
            assert_eq!(d.verdict, Verdict::Allow, "{k}");
            assert_eq!(d.matched, MatchedBy::Exception(0));
        }
        let d = decide(
            &s,
            &req(
                RegistryOperation::SetValue,
                r"HKLM\SYSTEM\CurrentControlSet\Services\Other",
                Some("Start"),
            ),
        );
        assert_eq!((d.verdict, d.matched), (Verdict::Deny, MatchedBy::Default));
        assert_eq!(
            d.resource,
            fold(r"\REGISTRY\MACHINE\SYSTEM\ControlSet002\Services\Other")
        );
    }

    #[test]
    fn deny_all_except_for_writes_reads_allowed() {
        let s = RegistrySection::default();
        let run = format!(r"\REGISTRY\USER\{SID}\Software\{SHELL_BRANCH}\Run");
        let d = decide(&s, &req(RegistryOperation::SetValue, &run, Some("Updater")));
        assert_eq!(d.verdict, Verdict::Deny);
        let d = decide(&s, &req(RegistryOperation::Read, &run, Some("Updater")));
        assert_eq!(d.verdict, Verdict::Allow);
        // Outside monitored keys: not evaluated.
        let d = decide(
            &s,
            &req(RegistryOperation::SetValue, r"HKCU\Software\App", Some("x")),
        );
        assert_eq!(
            (d.verdict, d.matched),
            (Verdict::Allow, MatchedBy::NotMonitored)
        );
    }

    #[test]
    fn explicit_read_deny() {
        let mut s = RegistrySection {
            monitor_all: true,
            ..RegistrySection::default()
        };
        s.exceptions.push(RegistryException::new(
            ExceptionAction::Deny,
            RegistryAccess::Read,
            r"HKLM\SAM",
        ));
        let d = decide(
            &s,
            &req(
                RegistryOperation::Read,
                r"\REGISTRY\MACHINE\SAM\SAM\Domains",
                None,
            ),
        );
        assert_eq!(d.verdict, Verdict::Deny);
    }

    #[test]
    fn wow64_view() {
        let s = RegistrySection::default();
        let d = decide(
            &s,
            &req(
                RegistryOperation::SetValue,
                &format!(r"\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\{SHELL_BRANCH}\Run"),
                Some("x"),
            ),
        );
        assert_eq!(d.verdict, Verdict::Deny);
        let mut s = RegistrySection::default();
        s.exceptions.push(RegistryException::new(
            ExceptionAction::Allow,
            RegistryAccess::Write,
            &format!(r"HKLM-64\SOFTWARE\{SHELL_BRANCH}\Run"),
        ));
        let native = &format!(r"HKLM\SOFTWARE\{SHELL_BRANCH}\Run");
        let wow = &format!(r"HKLM\SOFTWARE\WOW6432Node\{SHELL_BRANCH}\Run");
        assert_eq!(
            decide(&s, &req(RegistryOperation::SetValue, native, Some("x"))).verdict,
            Verdict::Allow
        );
        assert_eq!(
            decide(&s, &req(RegistryOperation::SetValue, wow, Some("x"))).verdict,
            Verdict::Deny
        );
    }

    #[test]
    fn value_patterns_and_monitored_values() {
        let s = RegistrySection::default();
        let winlogon = &format!(r"HKLM\SOFTWARE\{NT_BRANCH}\Winlogon");
        assert_eq!(
            decide(
                &s,
                &req(RegistryOperation::SetValue, winlogon, Some("Shell"))
            )
            .verdict,
            Verdict::Deny
        );
        assert_eq!(
            decide(
                &s,
                &req(
                    RegistryOperation::SetValue,
                    winlogon,
                    Some("LegalNoticeText")
                )
            )
            .matched,
            MatchedBy::NotMonitored
        );
        let ifeo = &format!(r"HKLM\SOFTWARE\{NT_BRANCH}\Image File Execution Options\sethc.exe");
        assert_eq!(
            decide(
                &s,
                &req(RegistryOperation::SetValue, ifeo, Some("Debugger"))
            )
            .verdict,
            Verdict::Deny
        );
        let mut s = RegistrySection::default();
        s.exceptions.push(RegistryException {
            value_pattern: Some("Updater*".to_owned()),
            ..RegistryException::new(ExceptionAction::Allow, RegistryAccess::SetValue, HKCU_RUN)
        });
        let run = HKCU_RUN;
        assert_eq!(
            decide(&s, &req(RegistryOperation::SetValue, run, Some("UpdaterX"))).verdict,
            Verdict::Allow
        );
        assert_eq!(
            decide(&s, &req(RegistryOperation::SetValue, run, Some("Evil"))).verdict,
            Verdict::Deny
        );
    }

    #[test]
    fn excluded_processes() {
        let s = RegistrySection {
            excluded_processes: vec!["powershell.exe".to_owned()],
            ..RegistrySection::default()
        };
        let d = decide(&s, &req(RegistryOperation::SetValue, HKCU_RUN, Some("x")));
        assert_eq!(
            (d.verdict, d.matched),
            (Verdict::Allow, MatchedBy::Excluded)
        );
    }

    #[test]
    fn default_monitored_keys_parse() {
        let e = env();
        for m in default_monitored_keys() {
            CompiledKey::new(
                &m.key_pattern,
                m.value_pattern.as_deref(),
                m.include_subkeys,
                e.user_sid.as_deref(),
                e.current_control_set,
            )
            .unwrap_or_else(|e| panic!("{}: {e:?}", m.key_pattern));
        }
        let palisade = r"HKLM\SOFTWARE\Palisade\Agent";
        assert_eq!(
            decide(
                &RegistrySection::default(),
                &req(RegistryOperation::DeleteKey, palisade, None)
            )
            .verdict,
            Verdict::Deny
        );
    }

    #[test]
    fn sids() {
        assert!(is_sid("S-1-5-18"));
        assert!(is_sid("S-1-5-21-1-2-3-1001_Classes"));
        assert!(!is_sid("S-1-"));
        assert!(!is_sid("S-1-5-x"));
    }

    #[test]
    fn actor_sid_fallback_hkcu_classes_and_double_backslashes_fail_closed() {
        use super::super::os_ids::HKCU_COM_HIJACK;

        let s = RegistrySection::default();
        let monitored = default_monitored_keys();
        let other_sid = "S-1-5-21-9-9-9-2002";

        // 1. Actor SID takes precedence over env.user_sid (multi-user host) and works when env.user_sid is None.
        let mut r_actor = req(
            RegistryOperation::SetValue,
            &format!(r"\REGISTRY\USER\{other_sid}\Software\{SHELL_BRANCH}\Run"),
            Some("Evil"),
        );
        r_actor.actor.user_sid = Some(other_sid.to_owned());
        assert_eq!(
            s.evaluate(&r_actor, &monitored, &env()).verdict,
            Verdict::Deny
        );
        let mut no_user_env = env();
        no_user_env.user_sid = None;
        assert_eq!(
            s.evaluate(&r_actor, &monitored, &no_user_env).verdict,
            Verdict::Deny
        );

        // 2. When BOTH actor.user_sid and env.user_sid are None, monitored HKCU keys fall back
        //    to HKU\* (fail closed) on \REGISTRY\USER\... and HKCU\... writes, while non-monitored
        //    keys stay NotMonitored, and Allow HKCU exceptions do NOT fail open.
        let r_no_sid = req(
            RegistryOperation::SetValue,
            &format!(r"\REGISTRY\USER\{other_sid}\Software\{SHELL_BRANCH}\Run"),
            Some("Evil"),
        );
        assert_eq!(
            s.evaluate(&r_no_sid, &monitored, &no_user_env).verdict,
            Verdict::Deny
        );
        let r_hkcu_no_sid = req(RegistryOperation::SetValue, HKCU_RUN, Some("Evil"));
        assert_eq!(
            s.evaluate(&r_hkcu_no_sid, &monitored, &no_user_env).verdict,
            Verdict::Deny
        );
        let r_benign = req(
            RegistryOperation::SetValue,
            &format!(r"\REGISTRY\USER\{other_sid}\Software\App"),
            Some("x"),
        );
        assert_eq!(
            s.evaluate(&r_benign, &monitored, &no_user_env).matched,
            MatchedBy::NotMonitored
        );
        let mut s_with_ex = RegistrySection::default();
        s_with_ex.exceptions.push(RegistryException::new(
            ExceptionAction::Allow,
            RegistryAccess::Write,
            HKCU_RUN,
        ));
        // Allow HKCU exception must NOT match when effective_sid is None.
        assert_eq!(
            s_with_ex
                .evaluate(&r_no_sid, &monitored, &no_user_env)
                .verdict,
            Verdict::Deny
        );
        // Deny HKCU exception DOES still match via HKU\* fallback when effective_sid is None.
        let mut s_deny_read = RegistrySection {
            monitor_all: true,
            ..RegistrySection::default()
        };
        s_deny_read.exceptions.push(RegistryException::new(
            ExceptionAction::Deny,
            RegistryAccess::Read,
            r"HKCU\Software\Secrets",
        ));
        let r_secret = req(
            RegistryOperation::Read,
            &format!(r"\REGISTRY\USER\{other_sid}\Software\Secrets\Token"),
            None,
        );
        assert_eq!(
            s_deny_read
                .evaluate(&r_secret, &monitored, &no_user_env)
                .verdict,
            Verdict::Deny
        );

        // 3. HKCU\Software\Classes\... expands to \REGISTRY\USER\<sid>_Classes\... so HKCU_COM_HIJACK matches.
        let forms = kernel_forms(HKCU_COM_HIJACK, Some(SID), true).unwrap();
        assert_eq!(
            forms,
            vec![
                format!(r"\REGISTRY\USER\{SID}\Software\Classes\CLSID\*\InprocServer32"),
                format!(r"\REGISTRY\USER\{SID}_Classes\CLSID\*\InprocServer32"),
            ]
        );
        for com_key in [
            format!(r"\REGISTRY\USER\{SID}_Classes\CLSID\{{1111-2222}}\InprocServer32"),
            format!(r"\REGISTRY\USER\{SID}\Software\Classes\CLSID\{{1111-2222}}\InprocServer32"),
        ] {
            let d = decide(&s, &req(RegistryOperation::SetValue, &com_key, Some("")));
            assert_eq!(d.verdict, Verdict::Deny, "{com_key}");
        }
        // Also denied via *_Classes fallback when SID is unknown.
        let d_com_nosid = s.evaluate(
            &req(
                RegistryOperation::SetValue,
                &format!(r"\REGISTRY\USER\{other_sid}_Classes\CLSID\{{1111}}\InprocServer32"),
                Some(""),
            ),
            &monitored,
            &no_user_env,
        );
        assert_eq!(d_com_nosid.verdict, Verdict::Deny);

        // 4. Consecutive backslashes are collapsed in kernel_forms and normalise_key.
        assert_eq!(
            kernel_forms(r"\REGISTRY\MACHINE\\SOFTWARE\\Vendor\\", None, false).unwrap(),
            vec![r"\REGISTRY\MACHINE\SOFTWARE\Vendor"]
        );
        let double_slash_run = format!(r"\REGISTRY\MACHINE\\SOFTWARE\\{SHELL_BRANCH}\\Run");
        assert_eq!(
            decide(
                &s,
                &req(RegistryOperation::SetValue, &double_slash_run, Some("x"))
            )
            .verdict,
            Verdict::Deny
        );
        let double_slash_ccs = r"\REGISTRY\MACHINE\SYSTEM\\CurrentControlSet\\Services\Evil";
        assert_eq!(
            decide(
                &s,
                &req(
                    RegistryOperation::SetValue,
                    double_slash_ccs,
                    Some("ImagePath")
                )
            )
            .verdict,
            Verdict::Deny
        );
    }
}
