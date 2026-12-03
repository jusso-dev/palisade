//! Content rule sources (`serde`) and compilation into scanner tables.

#![forbid(unsafe_code)]

use std::fmt;

use palisade_core::bytes::u32_le;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::pattern::Pattern;
use super::{MAX_RULES, MAX_STRINGS, MAX_STRINGS_PER_RULE, MAX_TAG_LEN, TAIL_SCAN_LEN};

/// Versioned set of organisation content rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSetSource {
    /// Rule set version reported in [`TagReport::rules_version`](super::TagReport::rules_version).
    pub version: u64,
    /// Organisation rules, at most [`MAX_RULES`].
    pub rules: Vec<RuleSource>,
}

/// One content tagging rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSource {
    /// Tag: 2–4 `[a-z0-9-]` segments (1–32 bytes each) joined by `:`, at most [`MAX_TAG_LEN`] bytes.
    pub tag: String,
    /// Only apply to valid PE images.
    #[serde(default)]
    pub require_pe: bool,
    /// Only apply to files of at most this many bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_file_size: Option<u64>,
    /// Skip this rule when the file starts with this pattern (or if unchecked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unless_start: Option<PatternSource>,
    /// Patterns to match (1 to [`MAX_STRINGS_PER_RULE`]).
    pub strings: Vec<StringSource>,
    /// How many strings must match.
    #[serde(default)]
    pub condition: Condition,
}

/// Pattern paired with its allowed file location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StringSource {
    /// Pattern to match.
    pub pattern: PatternSource,
    /// Where the first byte may appear.
    #[serde(default)]
    pub location: Location,
}

/// Pattern encoding (fixed length, at most [`MAX_PATTERN_LEN`](super::MAX_PATTERN_LEN) bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PatternSource {
    /// Hex bytes with optional `?` wildcard nibbles and whitespace.
    Hex(String),
    /// Exact UTF-8 bytes.
    Text(String),
    /// ASCII text encoded as UTF-16LE.
    WideText(String),
    /// PE image header (`MZ`, `e_lfanew` in `0x40..=0x400`, pointing to `PE\0\0`).
    PeImage,
}

/// Allowed starting file offset for a string match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum Location {
    /// Anywhere in scanned bytes.
    #[default]
    Anywhere,
    /// Exactly at this offset.
    At(u64),
    /// At or after this offset.
    From(u64),
    /// Half-open offset range `start..end`.
    Range {
        /// First allowed offset.
        start: u64,
        /// One past the last allowed offset.
        end: u64,
    },
    /// In a PE image's appended overlay data.
    Overlay,
    /// In the last `n` bytes of the file (`1..=TAIL_SCAN_LEN`).
    Tail(u64),
}

/// How many of a rule's strings must match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Condition {
    /// At least one string.
    #[default]
    Any,
    /// Every string.
    All,
    /// At least `n` strings (`1..=strings.len()`).
    AtLeast(u32),
}

/// Why a rule set failed validation or compilation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    /// Whether the error occurred in the built-in rules.
    pub builtin: bool,
    /// Index of the offending rule, if applicable.
    pub rule: Option<usize>,
    /// Index of the offending string within that rule, if applicable.
    pub string: Option<usize>,
    /// Failure reason.
    pub kind: RuleErrorKind,
}

/// Specific validation or compilation error for a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuleErrorKind {
    /// Too many rules or too many total strings.
    TooManyRules,
    /// Rule has no strings.
    NoStrings,
    /// Rule exceeds [`MAX_STRINGS_PER_RULE`].
    TooManyStrings,
    /// Tag syntax or length is invalid.
    BadTag,
    /// Organisation rule reuses a built-in tag.
    ReservedTag,
    /// Two rules share the same tag.
    DuplicateTag,
    /// Invalid hex pattern syntax.
    BadHex,
    /// Empty pattern.
    EmptyPattern,
    /// Pattern exceeds [`MAX_PATTERN_LEN`](super::MAX_PATTERN_LEN).
    PatternTooLong,
    /// Wide text contains non-ASCII characters.
    WideNotAscii,
    /// Non-anchored pattern lacks a [`MIN_ATOM_LEN`](super::MIN_ATOM_LEN) exact-byte run.
    NoAtom,
    /// Invalid [`Condition::AtLeast`] threshold.
    BadCondition,
    /// Empty range or out-of-bounds tail length.
    BadLocation,
    /// Search automaton construction failed.
    TooLarge,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.builtin {
            f.write_str("built-in ")?;
        }
        f.write_str("content rule")?;
        if let Some(rule) = self.rule {
            write!(f, " {rule}")?;
        }
        if let Some(string) = self.string {
            write!(f, ", string {string}")?;
        }
        write!(f, ": {:?}", self.kind)
    }
}

impl std::error::Error for RuleError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Matcher {
    Bytes(Pattern),
    PeImage,
}

const PE_IMAGE_LFANEW: std::ops::RangeInclusive<usize> = 0x40..=0x400;

impl Matcher {
    pub(super) fn span(&self) -> usize {
        match self {
            Self::Bytes(p) => p.len(),
            Self::PeImage => *PE_IMAGE_LFANEW.end() + 4,
        }
    }

    pub(super) fn cost(&self) -> u64 {
        match self {
            Self::Bytes(p) => u64::try_from(p.len()).unwrap_or(u64::MAX),
            Self::PeImage => 8,
        }
    }

    pub(super) fn matches_at(&self, buf: &[u8], at: usize) -> bool {
        let Some(rest) = buf.get(at..) else {
            return false;
        };
        match self {
            Self::Bytes(p) => p.matches(rest),
            Self::PeImage => {
                let lfanew = u32_le(rest, 0x3c).and_then(|v| usize::try_from(v).ok());
                rest.starts_with(b"MZ")
                    && lfanew.is_some_and(|e| {
                        PE_IMAGE_LFANEW.contains(&e) && rest.get(e..e + 4) == Some(&b"PE\0\0"[..])
                    })
            }
        }
    }

    fn atom(&self) -> Option<(usize, Vec<u8>)> {
        match self {
            Self::Bytes(p) => p.atom().map(|(at, bytes)| (at, bytes.to_vec())),
            Self::PeImage => Some((0, b"MZ".to_vec())),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct CompiledString {
    pub(super) matcher: Matcher,
    pub(super) location: Location,
}

#[derive(Debug, Clone)]
pub(super) struct CompiledRule {
    pub(super) tag: String,
    pub(super) require_pe: bool,
    pub(super) max_file_size: Option<u64>,
    pub(super) unless: Option<usize>,
    pub(super) strings: std::ops::Range<usize>,
    pub(super) need: usize,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Anchored {
    pub(super) start: u64,
    pub(super) string: usize,
}

#[derive(Debug, Clone)]
pub(super) struct Compiled {
    pub(super) strings: Vec<CompiledString>,
    pub(super) rules: Vec<CompiledRule>,
    pub(super) searcher: Option<aho_corasick::AhoCorasick>,
    pub(super) atom_users: Vec<Vec<(usize, usize)>>,
    pub(super) anchored: Vec<Anchored>,
    pub(super) window: usize,
    pub(super) prefixes: Vec<Matcher>,
    pub(super) prefix_len: usize,
}

pub(super) fn compile(
    builtin: &[RuleSource],
    org: Option<&RuleSetSource>,
) -> Result<Compiled, RuleError> {
    let org_rules = org.map_or(&[][..], |o| &o.rules[..]);
    if org_rules.len() > MAX_RULES {
        return Err(RuleError {
            builtin: false,
            rule: None,
            string: None,
            kind: RuleErrorKind::TooManyRules,
        });
    }
    let mut out = Compiled {
        strings: Vec::new(),
        rules: Vec::new(),
        searcher: None,
        atom_users: Vec::new(),
        anchored: Vec::new(),
        window: 1,
        prefixes: Vec::new(),
        prefix_len: 0,
    };
    let mut atoms: Vec<Vec<u8>> = Vec::new();
    let mut org_strings = 0_usize;
    let sources = builtin
        .iter()
        .enumerate()
        .map(|(i, r)| (true, i, r))
        .chain(org_rules.iter().enumerate().map(|(i, r)| (false, i, r)));
    for (is_builtin, index, rule) in sources {
        let err = |string, kind| RuleError {
            builtin: is_builtin,
            rule: Some(index),
            string,
            kind,
        };
        if !is_builtin {
            org_strings = org_strings.saturating_add(rule.strings.len());
            if org_strings > MAX_STRINGS {
                return Err(err(None, RuleErrorKind::TooManyRules));
            }
        }
        check_tag(&rule.tag).map_err(|k| err(None, k))?;
        if !is_builtin && builtin.iter().any(|b| b.tag == rule.tag) {
            return Err(err(None, RuleErrorKind::ReservedTag));
        }
        if out.rules.iter().any(|r| r.tag == rule.tag) {
            return Err(err(None, RuleErrorKind::DuplicateTag));
        }
        if rule.strings.is_empty() {
            return Err(err(None, RuleErrorKind::NoStrings));
        }
        if rule.strings.len() > MAX_STRINGS_PER_RULE {
            return Err(err(None, RuleErrorKind::TooManyStrings));
        }
        let need = match rule.condition {
            Condition::Any => 1,
            Condition::All => rule.strings.len(),
            Condition::AtLeast(n) => usize::try_from(n)
                .ok()
                .filter(|n| (1..=rule.strings.len()).contains(n))
                .ok_or_else(|| err(None, RuleErrorKind::BadCondition))?,
        };
        let first = out.strings.len();
        for (si, s) in rule.strings.iter().enumerate() {
            let matcher = compile_pattern(&s.pattern).map_err(|k| err(Some(si), k))?;
            check_location(s.location).map_err(|k| err(Some(si), k))?;
            add_string(&mut out, &mut atoms, matcher, s.location).map_err(|k| err(Some(si), k))?;
        }
        let strings = first..out.strings.len();
        let unless = match &rule.unless_start {
            Some(p) => {
                let matcher = compile_pattern(p).map_err(|k| err(None, k))?;
                out.prefix_len = out.prefix_len.max(matcher.span());
                out.prefixes.push(matcher);
                Some(out.prefixes.len() - 1)
            }
            None => None,
        };
        out.rules.push(CompiledRule {
            tag: rule.tag.clone(),
            require_pe: rule.require_pe,
            max_file_size: rule.max_file_size,
            unless,
            strings,
            need,
        });
    }
    out.anchored.sort_by_key(|a| (a.start, a.string));
    if !atoms.is_empty() {
        out.searcher = Some(
            aho_corasick::AhoCorasick::builder()
                .match_kind(aho_corasick::MatchKind::Standard)
                .build(&atoms)
                .map_err(|_| RuleError {
                    builtin: false,
                    rule: None,
                    string: None,
                    kind: RuleErrorKind::TooLarge,
                })?,
        );
    }
    Ok(out)
}

fn add_string(
    out: &mut Compiled,
    atoms: &mut Vec<Vec<u8>>,
    matcher: Matcher,
    location: Location,
) -> Result<(), RuleErrorKind> {
    let index = out.strings.len();
    out.window = out.window.max(matcher.span());
    if let Location::At(start) = location {
        out.anchored.push(Anchored {
            start,
            string: index,
        });
    } else {
        let (offset, atom) = matcher.atom().ok_or(RuleErrorKind::NoAtom)?;
        let id = atoms.iter().position(|a| *a == atom).unwrap_or_else(|| {
            atoms.push(atom);
            out.atom_users.push(Vec::new());
            atoms.len() - 1
        });
        if let Some(users) = out.atom_users.get_mut(id) {
            users.push((index, offset));
        }
    }
    out.strings.push(CompiledString { matcher, location });
    Ok(())
}

fn compile_pattern(p: &PatternSource) -> Result<Matcher, RuleErrorKind> {
    Ok(match p {
        PatternSource::Hex(text) => Matcher::Bytes(Pattern::from_hex(text)?),
        PatternSource::Text(text) => Matcher::Bytes(Pattern::from_text(text, false)?),
        PatternSource::WideText(text) => Matcher::Bytes(Pattern::from_text(text, true)?),
        PatternSource::PeImage => Matcher::PeImage,
    })
}

fn check_location(location: Location) -> Result<(), RuleErrorKind> {
    match location {
        Location::Range { start, end } if start >= end => Err(RuleErrorKind::BadLocation),
        Location::Tail(n) if n == 0 || n > TAIL_SCAN_LEN => Err(RuleErrorKind::BadLocation),
        _ => Ok(()),
    }
}

fn check_tag(tag: &str) -> Result<(), RuleErrorKind> {
    let segs: Vec<&str> = tag.split(':').collect();
    let ok = tag.len() <= MAX_TAG_LEN
        && (2..=4).contains(&segs.len())
        && segs.iter().all(|s| {
            (1..=32).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    ok.then_some(()).ok_or(RuleErrorKind::BadTag)
}

pub(super) fn digest(set: &RuleSetSource) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"palisade-content-rules-v1\0");
    h.update(set.version.to_le_bytes());
    len(&mut h, set.rules.len());
    for rule in &set.rules {
        len(&mut h, rule.tag.len());
        h.update(rule.tag.as_bytes());
        h.update([u8::from(rule.require_pe)]);
        match rule.max_file_size {
            Some(v) => tagged(&mut h, 1, &[v]),
            None => h.update([0]),
        }
        match &rule.unless_start {
            Some(p) => {
                h.update([1]);
                pattern(&mut h, p);
            }
            None => h.update([0]),
        }
        len(&mut h, rule.strings.len());
        for s in &rule.strings {
            pattern(&mut h, &s.pattern);
            match s.location {
                Location::Anywhere => h.update([0]),
                Location::At(n) => tagged(&mut h, 1, &[n]),
                Location::From(n) => tagged(&mut h, 2, &[n]),
                Location::Range { start, end } => tagged(&mut h, 3, &[start, end]),
                Location::Overlay => h.update([4]),
                Location::Tail(n) => tagged(&mut h, 5, &[n]),
            }
        }
        match rule.condition {
            Condition::Any => h.update([0]),
            Condition::All => h.update([1]),
            Condition::AtLeast(n) => tagged(&mut h, 2, &[u64::from(n)]),
        }
    }
    h.finalize().into()
}

fn len(h: &mut Sha256, n: usize) {
    h.update(u64::try_from(n).unwrap_or(u64::MAX).to_le_bytes());
}

fn tagged(h: &mut Sha256, tag: u8, values: &[u64]) {
    h.update([tag]);
    for v in values {
        h.update(v.to_le_bytes());
    }
}

fn pattern(h: &mut Sha256, p: &PatternSource) {
    match compile_pattern(p) {
        Ok(Matcher::Bytes(p)) => {
            h.update([0]);
            p.encode(h);
        }
        Ok(Matcher::PeImage) => h.update([1]),
        Err(_) => h.update([0xff]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(tag: &str, strings: Vec<StringSource>) -> RuleSource {
        RuleSource {
            tag: tag.to_owned(),
            require_pe: false,
            max_file_size: None,
            unless_start: None,
            strings,
            condition: Condition::Any,
        }
    }
    fn hex(h: &str) -> StringSource {
        StringSource {
            pattern: PatternSource::Hex(h.to_owned()),
            location: Location::Anywhere,
        }
    }
    fn org(rules: Vec<RuleSource>) -> RuleSetSource {
        RuleSetSource { version: 7, rules }
    }
    fn compile_err(set: &RuleSetSource) -> RuleError {
        compile(&[], Some(set)).unwrap_err()
    }

    #[test]
    fn tags_and_limits() {
        for good in ["a:b", "installer:in-house", "a:b:c:d", "x1:2y"] {
            assert_eq!(check_tag(good), Ok(()), "{good}");
        }
        let long = format!("a:{}", "b".repeat(33));
        for bad in [
            "",
            "a",
            "A:b",
            "a:",
            ":b",
            "a::b",
            "a:b:c:d:e",
            "a_b:c",
            "a b:c",
            "a:é",
            &long,
        ] {
            assert_eq!(check_tag(bad), Err(RuleErrorKind::BadTag), "{bad}");
        }
        let e = compile_err(&org(vec![rule("a:b", vec![])]));
        assert_eq!((e.rule, e.kind), (Some(0), RuleErrorKind::NoStrings));
        assert_eq!(
            compile_err(&org(vec![rule(
                "a:b",
                vec![hex("41 42 43"); MAX_STRINGS_PER_RULE + 1]
            )]))
            .kind,
            RuleErrorKind::TooManyStrings
        );
        let too_many_rules: Vec<_> = (0..=MAX_RULES)
            .map(|i| rule(&format!("a:r{i}"), vec![hex("41 42 43")]))
            .collect();
        assert_eq!(
            compile_err(&org(too_many_rules)).kind,
            RuleErrorKind::TooManyRules
        );
        const { assert!(MAX_RULES * MAX_STRINGS_PER_RULE > MAX_STRINGS) };
        let too_many_strings: Vec<_> = (0..MAX_RULES)
            .map(|i| {
                rule(
                    &format!("a:r{i}"),
                    vec![hex("41 42 43"); MAX_STRINGS_PER_RULE],
                )
            })
            .collect();
        assert_eq!(
            compile_err(&org(too_many_strings)).kind,
            RuleErrorKind::TooManyRules
        );
    }

    #[test]
    fn atoms_conditions_locations_and_reserved() {
        let e = compile_err(&org(vec![rule("a:b", vec![hex("41"), hex("41 ?? 42")])]));
        assert_eq!((e.string, e.kind), (Some(0), RuleErrorKind::NoAtom));
        let at = StringSource {
            pattern: PatternSource::Hex("41".to_owned()),
            location: Location::At(5),
        };
        assert!(compile(&[], Some(&org(vec![rule("a:b", vec![at])]))).is_ok());
        let unless = RuleSource {
            unless_start: Some(PatternSource::Hex("4?".to_owned())),
            ..rule("a:b", vec![hex("41 42 43")])
        };
        assert!(compile(&[], Some(&org(vec![unless]))).is_ok());

        for (condition, ok) in [
            (Condition::AtLeast(0), false),
            (Condition::AtLeast(1), true),
            (Condition::AtLeast(2), true),
            (Condition::AtLeast(3), false),
            (Condition::All, true),
        ] {
            let r = RuleSource {
                condition,
                ..rule("a:b", vec![hex("41 42 43"), hex("44 45 46")])
            };
            let res = compile(&[], Some(&org(vec![r])));
            assert_eq!(res.is_ok(), ok, "{condition:?}");
            if !ok {
                assert_eq!(res.unwrap_err().kind, RuleErrorKind::BadCondition);
            }
        }
        for (location, ok) in [
            (Location::Range { start: 4, end: 4 }, false),
            (Location::Range { start: 4, end: 5 }, true),
            (Location::Tail(0), false),
            (Location::Tail(TAIL_SCAN_LEN), true),
            (Location::Tail(TAIL_SCAN_LEN + 1), false),
        ] {
            let s = StringSource {
                pattern: PatternSource::Hex("41 42 43".to_owned()),
                location,
            };
            assert_eq!(
                compile(&[], Some(&org(vec![rule("a:b", vec![s])]))).is_ok(),
                ok,
                "{location:?}"
            );
        }

        let builtin = [rule("installer:x", vec![hex("41 42 43")])];
        let e = compile(
            &builtin,
            Some(&org(vec![rule("installer:x", vec![hex("44 45 46")])])),
        )
        .unwrap_err();
        assert_eq!((e.builtin, e.kind), (false, RuleErrorKind::ReservedTag));
        let twice = org(vec![
            rule("a:b", vec![hex("41 42 43")]),
            rule("a:b", vec![hex("44 45 46")]),
        ]);
        let e = compile(&builtin, Some(&twice)).unwrap_err();
        assert_eq!((e.rule, e.kind), (Some(1), RuleErrorKind::DuplicateTag));
        assert!(e.to_string().contains("content rule 1"));

        let shared = org(vec![
            rule("a:b", vec![hex("41 42 43 ?? 01")]),
            rule("a:c", vec![hex("41 42 43 ?? 02"), hex("44 45 46")]),
        ]);
        let c = compile(&[], Some(&shared)).unwrap();
        assert_eq!(c.atom_users.len(), 2);
        assert_eq!(c.atom_users[0], vec![(0, 0), (1, 0)]);
        assert_eq!(c.window, 5);
    }

    #[test]
    fn digest_and_pe_matcher() {
        let a = org(vec![rule("a:b", vec![hex("4d5a 90")])]);
        let b = org(vec![rule("a:b", vec![hex("4D 5A 90")])]);
        let text = org(vec![rule(
            "a:b",
            vec![StringSource {
                pattern: PatternSource::Text("MZ\u{90}".to_owned()),
                location: Location::Anywhere,
            }],
        )]);
        assert_eq!(digest(&a), digest(&b));
        assert_ne!(digest(&a), digest(&text));
        for mutator in [
            (|s: &mut RuleSetSource| s.version = 8) as fn(&mut RuleSetSource),
            |s| s.rules[0].strings[0].location = Location::From(0),
            |s| s.rules[0].require_pe = true,
            |s| s.rules[0].condition = Condition::All,
        ] {
            let mut changed = a.clone();
            mutator(&mut changed);
            assert_ne!(digest(&a), digest(&changed));
        }

        let mut image = vec![0_u8; 0x200];
        image[..2].copy_from_slice(b"MZ");
        image[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        image[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert!(Matcher::PeImage.matches_at(&image, 0));
        assert!(!Matcher::PeImage.matches_at(&image, 1));
        assert!(!Matcher::PeImage.matches_at(&image[..0x83], 0));
        image[0x3c..0x40].copy_from_slice(&0x20_u32.to_le_bytes());
        assert!(!Matcher::PeImage.matches_at(&image, 0));
        image[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(!Matcher::PeImage.matches_at(&image, 0));
        assert!(!Matcher::PeImage.matches_at(&image, usize::MAX));
    }
}
