//! Matching one criterion against the facts about one object (#31, #32).
//!
//! A [`Criterion`] is compiled once, when the policy is loaded, into a
//! [`CompiledCriterion`]: regular expressions and wildcards become
//! automata, and literal values are normalised and case-folded. Matching
//! then does no compilation and runs in time linear in the fact's length.
//!
//! # Three-valued results
//!
//! Every evaluation gives a [`Tri`]: `Match`, `NoMatch`, or `Unknown` when a
//! fact the criterion needs is missing or cannot be trusted. A negative
//! operator is the Kleene negation of its positive form, so a negated test
//! of an unknown fact is `Unknown`, never `Match`: "does not contain X" is
//! not satisfied by a value nobody computed. A whole tree combines these
//! results with the same logic, and a rule only matches on `Match`
//! ([`crate::condition`]), so `Unknown` never allows.
//!
//! # Several values
//!
//! A positive operator matches if **any** value matches. A negative
//! operator matches if **no** value matches: `not_contains [a, b]` means
//! the fact contains neither `a` nor `b`.
//!
//! # Comparing text
//!
//! Strings are compared after Unicode NFC normalisation, so composed and
//! decomposed spellings of one name are equal. Unless the criterion sets
//! `case_sensitive: true`, both sides are then folded with the Unicode
//! simple upper-case mapping: one character to one character, with no
//! locale rules, so the result does not depend on the machine's language.
//! This is how NTFS compares names: `i`, `I` and the dotless `ı` are equal
//! everywhere, and the dotted capital `İ` is distinct from all three. A
//! character whose upper case is several characters, such as `ß`, is left
//! as it is. Hash values are compared as hex digits in either case.
//!
//! Names in a path (`path.full`, `path.directory`, `path.file_name`,
//! `path.extension` and `path.share`) are compared as NTFS compares them
//! instead (#399, [`fold_path`]): the fact is not NFC-normalised, since
//! the volume stores names as written and a composed and a decomposed
//! spelling are two files, and both sides are upper-cased with the NTFS
//! upcase table ([`palisade_core::upcase`]), which leaves `ı`, `ſ` and the
//! Kelvin sign apart from ASCII (`ſetup.exe` is not `SETUP.EXE`) and folds
//! some characters Unicode does not (`ᾀ` is `ᾈ`). A rule's value is read in
//! NFC, the form a bundle stores text in, before it is upper-cased.
//!
//! # Paths
//!
//! Path facts and path values pass through the same lexical normalisation
//! ([`palisade_core::path`]). A path criterion evaluates to `Unknown` when
//! the path is missing, is not a drive or UNC path, or contains a short
//! (8.3) name the agent could not expand. A mapped network drive matches in
//! both its drive form and its UNC form ([`PathFact::alias`]).
//!
//! On a volume whose case folding is not known to be the standard NTFS
//! table ([`PathFact::fold_unknown`], every network share among them), the
//! folded key is not proof either way: the volume may treat `ſetup.exe`
//! and `SETUP.EXE` as one name. A path test is then `Unknown`, with
//! [`Note::FoldUnknown`], whenever its result would relax its rule: a miss
//! (or, negated, a match) in a `deny` or `audit`, so the decision falls to
//! `unknown_as` and the implicit deny (ADR 0018); and a match in a rule
//! that lets the object run, trusts it or excludes it, so a path allow
//! there never matches. The direction counts the `not` nodes above the
//! criterion ([`CompiledCriterion::eval_under`]).
//!
//! On `path.full` and `path.directory`:
//!
//! - `starts_with` ends at a component boundary: `C:\Tools` matches
//!   `C:\Tools\a.exe` but not `C:\ToolsX\a.exe`.
//! - A value may start with a path variable, such as `%PROGRAMFILES%\App`,
//!   for `equals`, `starts_with` and `wildcard` and their negations. The
//!   variable is expanded for this evaluation ([`PathVariables`]); a
//!   variable with no value makes the criterion `Unknown`.
//! - In wildcards, `*` matches any run of characters within one component
//!   (as a whole component it needs at least one character, so `C:\*`
//!   does not match the bare root `C:\`),
//!   `?` exactly one character other than `\`, and `**` any run of
//!   characters across components. As a whole component (`\**\`, a
//!   trailing `\**` or a leading `**\`), `**` matches zero or more whole
//!   components, so `C:\a\**` matches `C:\a` itself and everything below
//!   it, and `C:\a\**\b.exe` matches `C:\a\b.exe`. `[*]` and `[?]` match
//!   a literal `*` or `?`. A value written with `/` is read with `\`.
//! - An alternate data stream is its own object. On `path.full`, a value
//!   that does not name a stream never matches one, and a value that names
//!   a stream only matches streams: `C:\x\*` does not match
//!   `C:\x\a.txt:payload`, `C:\x\*:*` does, and `**:**` matches no plain
//!   file. A value names a stream when its last component has a `:` that is
//!   not a drive letter's. `match_ads: true`, on a positive test of
//!   `path.full`, lets a value that names no stream also match the streams
//!   of a file it matches; a negative test cannot take it, so a stream never
//!   escapes a rule written for its file. A regular expression is never
//!   tested against a stream's own name, so by default it never matches a
//!   stream; with `match_ads: true` it is tested against the file that holds
//!   the stream, and matches the stream if it matches that file. `path.directory`, `path.file_name` and
//!   `path.extension` describe the file that holds the stream.
//!
//! On every other string field, `*` and `**` match any run of characters,
//! and `?` matches one.
//!
//! **Path identity is only trusted where users cannot write.** In a rule
//! that lets an object run, trusts it or excludes it (an allow, and the
//! other actions with [`ActionKind::needs_identity`], #34), a positive
//! `path.*` test that would match evaluates to `Unknown`,
//! with the note [`Note::PathAclUnsafe`], unless the facts show that the
//! file is on a fixed local volume and that no non-administrative principal
//! can write it or a directory above it ([`PathFact::acl_proven`]). On a
//! removable, optical or network volume, or one of unknown kind, the ACL
//! proves nothing: whoever holds the disk, or the server, decides what its
//! folders hold.
//! `Unknown` rather than `NoMatch`, so that the test also fails closed under
//! negation.
//!
//! # Regular expressions
//!
//! `regex` and `not_regex` use a linear-time engine with RE2 semantics (a
//! lazy DFA with a PikeVM fallback; no backtracking).
//! Patterns are anchored at both ends and are case-insensitive unless
//! `case_sensitive: true`. Case-insensitive matching uses the engine's
//! Unicode simple case folding, which differs from the folding above for a
//! few characters (the dotless `ı` does not match `i` or `I`). On path
//! fields the fact is the normalised path, so write `\\` for each
//! separator. These constructs are not supported and are rejected when the
//! policy is validated:
//!
//! - look-around: `(?=…)`, `(?!…)`, `(?<=…)`, `(?<!…)`. Write the negative
//!   part as a second criterion with `not_regex`, in an `all` with the first.
//! - backreferences: `\1`, `\k<name>`.
//! - patterns whose compiled form exceeds [`REGEX_SIZE_LIMIT`].
//!
//! Path variables are not expanded inside regular expressions.
//!
//! `anchored: false` lets a pattern match anywhere in the fact instead of
//! the whole fact (`Suite [0-9]+` then matches `Example Suite 12 (x64)`).
//! Only `regex` and `not_regex` take it.
//!
//! # Versions
//!
//! A version is up to four dot-separated numbers, each at most 65535, with
//! missing parts read as zero: `10.0` equals `10.0.0.0`. Facts may also
//! separate the numbers with commas (`10, 0, 19041, 1`). A fact with a
//! non-numeric suffix (`10.0.19041.1 (release)`) is compared without it,
//! with the note [`Note::VersionSuffixStripped`]. A fact that is not a
//! version at all is `Unknown`, with [`Note::VersionUnparseable`], so it
//! never satisfies a version test in either direction. The bounds mean the
//! same in allow and deny rules: `version_between [min, max]` includes both.
//! On version fields, `equals` and `not_equals` compare versions too.
//!
//! # Signers
//!
//! A signer criterion looks at every signature on the object and matches
//! if any of them matches. By default only signatures whose status is
//! valid, valid with an expired but timestamped certificate, or
//! catalog-signed take part: a revoked, untrusted, expired or
//! digest-mismatched signature never vouches for an object, and an
//! unsigned object matches no signer. The criterion's `signer` options
//! choose other statuses, a source and an index, and add constraints on the
//! same signature; see [`signer`].
//!
//! # Context
//!
//! Context criteria (#33) test the user, device and session in
//! [`EvalContext::context`] rather than the object. They follow the same
//! rules: a fact that was not collected is `Unknown`, and so is its
//! negation.
//!
//! - SIDs (`user.sid`, `user.primary_group`) are compared in canonical
//!   form: `s-1-5-32-544` equals `S-1-5-32-544`, and leading zeros are
//!   ignored. A SID fact that is not a SID is `Unknown`, with
//!   [`Note::FactMalformed`].
//! - Sets (`user.groups`, `device.groups`, `device.tags`) take `member_of`
//!   and `not_member_of`: `member_of` matches if the set holds any value,
//!   `not_member_of` if it holds none. Group members are SIDs or
//!   cloud-directory object IDs (GUIDs, in any case); a member of the fact
//!   that is neither is unknown, with [`Note::FactMalformed`], so it never
//!   lets `not_member_of` match. Tags are text, and case-insensitive unless
//!   `case_sensitive: true`.
//! - `user.name` is tested against both the account name (`DOMAIN\user`)
//!   and the user principal name, and matches if either does. A form that
//!   was not collected counts as `Unknown`, so a negative test only matches
//!   when both forms are known. Regular expressions are not allowed on it
//!   (#32); match principals by SID where you can.
//! - Yes-or-no facts take `is_true` and `is_false`, with no values.
//! - `session.type` takes `equals` and `not_equals` with the names
//!   `console`, `rdp`, `remote_shell`, `service`, `batch` and `network`.
//! - The other device and session facts are text or versions, compared as
//!   above.
//!
//! ## Numbers, levels and dates
//!
//! `eq`, `ne`, `gt`, `ge`, `lt`, `le` and `between` compare whole numbers
//! (`device.os_build`, `session.id`), integrity levels (`user.integrity_level`,
//! ordered `untrusted` < `low` < `medium` < `medium_plus` < `high` <
//! `system` < `protected`) and dates (`time.date`, `YYYY-MM-DD`, which also
//! takes `date_between`). `between` and `date_between` take a minimum and a
//! maximum and include both. Numbers are decimal with no sign, at most
//! 2^64 - 1.
//!
//! ## Addresses
//!
//! `session.client_ip` is one address and `net.ip` the set of local
//! addresses; a test of the set matches if any address matches.
//! `ip_in_cidr` takes CIDR blocks (`10.0.0.0/8`, `2001:db8::/32`, whose
//! address must be the first of the block), `ip_between` takes ranges
//! (`192.168.1.10-192.168.1.20`, or `192.168.1.10-20`), and `ip_wildcard`
//! takes IPv4 octet patterns (`10.*.*.*`). `equals` compares addresses, and
//! the set operators test members of `net.ip`. An IPv4 address written in
//! IPv6 form (`::ffff:10.0.0.1`) is the IPv4 address. [`net`] parses all of
//! these, and scopes (#38) use it too. `net.mac` holds MAC addresses
//! (`aa:bb:cc:01:02:03`, `AA-BB-CC-01-02-03` or `aabbcc010203`).
//!
//! ## Sets
//!
//! `member_of` and `any_of` match if the set holds any value, `all_of` if it
//! holds every value, and `not_member_of` if it holds none. A member of a
//! principal set that is neither a SID nor an object ID makes a value it
//! might be unknown, so it never lets `not_member_of` match or `all_of` fail.
//! `net.ip` is a set of addresses: a set test (`member_of`, `any_of`,
//! `all_of`, `not_member_of`) compares the listed addresses with it, so
//! `all_of` needs every one present, while a network test (`ip_in_cidr`,
//! `ip_between`, `ip_wildcard`) matches if any local address does.
//! `net.dns_suffix` and `net.location` are sets of names, compared like tags.
//!
//! ## Directory units
//!
//! `user.ou` and `device.ou` read the distinguished name of the user's or
//! device's directory object and test the unit it is in: the name without
//! its first component. Names are compared component by component, without
//! case or spaces around `=` and `,`, after decoding the escapes of RFC 4514
//! (`\,` and `\2C` are the same comma). A name with an escape RFC 4514
//! does not define cannot be compared: as a rule value it is invalid, and as
//! a fact it is unknown. `include_sub_ous: true` also matches units below
//! the named one.
//!
//! ## Time
//!
//! The agent supplies the weekday, time of day and date in the clock the
//! policy's `time_zone_basis` names, from its trusted clock, and leaves them
//! out when the clock cannot be trusted, so every time test is then unknown
//! and an allow that depends on the time fails closed (#18). `weekday_in`
//! takes `mon` to `sun`. `time_between [start, end]` (`HH:MM`) includes the
//! start and excludes the end, and wraps midnight when the end is before
//! the start (`22:00`, `06:00`); an empty window is rejected.
//!
//! ## Failing closed in mandatory blocklists
//!
//! A criterion in a mandatory blocklist may be `safety_critical: true`. When
//! it is unknown, it counts towards the deny applying, so a shipped
//! blocklist blocks an object whose facts are missing instead of letting it
//! through ([`crate::condition::CompiledMatch::eval_mandatory`], #87).
//! Validation rejects the option anywhere else.

pub mod net;
pub mod signer;

use std::net::IpAddr;

use regex_automata::meta::Regex;
use unicode_normalization::UnicodeNormalization;

use palisade_core::path::{NormalizedPath, normalize};

use crate::context::{
    ContextFact, Date, EvaluationContext, IntegrityLevel, SessionType, Weekday,
    normalize_principal, normalize_principal_into, normalize_sid, normalize_sid_into,
    parse_time_of_day,
};
use crate::facts::{ObjectFacts, PathFact, PathVariable, PathVariables};
use crate::model::limits::MAX_VALUE_BYTES;
use crate::model::{ActionKind, Criterion, Field, FieldClass, Operator};

/// The most memory a compiled regular expression or wildcard may use, in
/// bytes. Larger patterns are rejected when the policy is validated.
pub const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// The most regular expression values in one policy.
pub const MAX_REGEXES_PER_POLICY: usize = 2000;

/// A three-valued result, with Kleene logic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Tri {
    /// The test failed.
    NoMatch = 0,
    /// The test passed.
    Match = 1,
    /// A fact the test needs is missing or cannot be trusted.
    Unknown = 2,
}

impl Tri {
    /// `Match` for `true`, `NoMatch` for `false`.
    #[must_use]
    pub const fn from_bool(b: bool) -> Self {
        if b { Self::Match } else { Self::NoMatch }
    }

    /// Kleene AND: `NoMatch` if either is `NoMatch`, else `Unknown` if
    /// either is `Unknown`, else `Match`.
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::NoMatch, _) | (_, Self::NoMatch) => Self::NoMatch,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Match, Self::Match) => Self::Match,
        }
    }

    /// Kleene OR: `Match` if either is `Match`, else `Unknown` if either is
    /// `Unknown`, else `NoMatch`.
    #[must_use]
    pub const fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Match, _) | (_, Self::Match) => Self::Match,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::NoMatch, Self::NoMatch) => Self::NoMatch,
        }
    }

    /// Kleene NOT: `Unknown` stays `Unknown`.
    #[must_use]
    pub const fn not(self) -> Self {
        match self {
            Self::NoMatch => Self::Match,
            Self::Match => Self::NoMatch,
            Self::Unknown => Self::Unknown,
        }
    }
}

/// Something an evaluation noticed, for the decision trace (#41).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Note {
    /// A fact the criterion needs was not provided.
    FactMissing = 0,
    /// A path test in a rule that lets an object run, trusts it or excludes
    /// it matched a path that users may be able to write, whose
    /// permissions are unknown, or that is not on a fixed local volume.
    PathAclUnsafe = 1,
    /// The path contains a short (8.3) name the agent could not expand.
    ShortNameUnresolved = 2,
    /// The path is not a drive or UNC path, such as an unmapped device path.
    PathUnresolved = 3,
    /// A value names a path variable that has no value here.
    UnknownVariable = 4,
    /// A version fact is not a version.
    VersionUnparseable = 5,
    /// A version fact had a non-numeric suffix, which was ignored.
    VersionSuffixStripped = 6,
    /// The object has signatures, but none with a trusted status.
    SignerNotTrusted = 7,
    /// A fact is not in the form its field needs, such as a digest of the
    /// wrong length.
    FactMalformed = 8,
    /// The agent ran out of the rule's budget before it collected a probed
    /// fact (#33, #329).
    ConditionTimeout = 9,
    /// The path is on a volume whose case folding is not known to be the
    /// standard NTFS table, such as any network share (#399): two names
    /// that fold apart here may be one name there, and the reverse.
    FoldUnknown = 10,
    /// A criterion's library hash set (#368) is not in the policy at the
    /// pinned version, or is not a set for its field.
    SetUnresolved = 11,
}

impl Note {
    /// Every note, in code order.
    pub const ALL: [Self; 12] = [
        Self::FactMissing,
        Self::PathAclUnsafe,
        Self::ShortNameUnresolved,
        Self::PathUnresolved,
        Self::UnknownVariable,
        Self::VersionUnparseable,
        Self::VersionSuffixStripped,
        Self::SignerNotTrusted,
        Self::FactMalformed,
        Self::ConditionTimeout,
        Self::FoldUnknown,
        Self::SetUnresolved,
    ];

    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FactMissing => "fact_missing",
            Self::PathAclUnsafe => "path_acl_unsafe",
            Self::ShortNameUnresolved => "short_name_unresolved",
            Self::PathUnresolved => "path_unresolved",
            Self::UnknownVariable => "unknown_variable",
            Self::VersionUnparseable => "version_unparseable",
            Self::VersionSuffixStripped => "version_suffix_stripped",
            Self::SignerNotTrusted => "signer_not_trusted",
            Self::FactMalformed => "fact_malformed",
            Self::ConditionTimeout => "condition_timeout",
            Self::FoldUnknown => "fold_unknown",
            Self::SetUnresolved => "set_unresolved",
        }
    }
}

/// A set of [`Note`]s.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Notes(u16);

impl Notes {
    /// Adds a note.
    pub fn insert(&mut self, note: Note) {
        self.0 |= 1 << (note as u8);
    }

    /// Adds every note in `other`.
    pub fn extend(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Whether the set holds `note`.
    #[must_use]
    pub const fn contains(self, note: Note) -> bool {
        self.0 & (1 << (note as u8)) != 0
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The notes in the set, in code order.
    pub fn iter(self) -> impl Iterator<Item = Note> {
        Note::ALL.into_iter().filter(move |n| self.contains(*n))
    }
}

/// The result of evaluating one criterion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evaluation {
    /// Whether the criterion matched.
    pub result: Tri,
    /// What the evaluation noticed.
    pub notes: Notes,
}

/// What an evaluation needs besides the object's facts.
#[derive(Clone, Copy, Debug)]
pub struct EvalContext<'a> {
    /// The action of the rule the criterion belongs to. A rule that lets
    /// an object run, trusts it or excludes it
    /// ([`ActionKind::needs_identity`]) only trusts a path where users
    /// cannot write.
    pub action: ActionKind,
    /// The path variables, expanded for the user the process runs as.
    pub variables: &'a PathVariables,
    /// The user, device and session, for context criteria (#33).
    pub context: &'a EvaluationContext,
}

/// A version: four 16-bit parts, compared part by part.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub [u16; 4]);

impl Version {
    /// Reads a version written as 1 to 4 dot-separated decimal numbers,
    /// each at most 65535, with nothing else: the form a criterion value
    /// must have.
    #[must_use]
    pub fn parse_strict(s: &str) -> Option<Self> {
        if !s.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return None;
        }
        match Self::parse_fact(s)? {
            (version, false) => Some(version),
            (_, true) => None,
        }
    }

    /// Reads a version fact: leading white space is skipped, then 1 to 4
    /// numbers are read, separated by `.` or by `,` and optional spaces (as
    /// some version resources write them, `10, 0, 19041, 1`). Anything after
    /// them is ignored if it does not start with a digit, `.` or `,`.
    /// Returns the version and whether a suffix was ignored.
    #[must_use]
    pub fn parse_fact(s: &str) -> Option<(Self, bool)> {
        let mut parts = [0u16; 4];
        let mut rest = s.trim_start();
        for (i, part) in parts.iter_mut().enumerate() {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return None;
            }
            *part = rest[..digits].parse().ok()?;
            rest = &rest[digits..];
            if i == 3 {
                break;
            }
            if let Some(after) = rest.strip_prefix('.') {
                rest = after;
            } else if let Some(after) = rest.strip_prefix(',') {
                rest = after.trim_start_matches(' ');
            } else {
                break;
            }
        }
        if rest.starts_with(|c: char| c.is_ascii_digit() || c == '.' || c == ',') {
            return None;
        }
        Some((Self(parts), !rest.is_empty()))
    }
}

impl core::fmt::Display for Version {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let [a, b, c, d] = self.0;
        write!(f, "{a}.{b}.{c}.{d}")
    }
}

/// Why a criterion could not be compiled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompileError {
    /// The index of the value at fault, or `None` for the criterion as a
    /// whole.
    pub value: Option<usize>,
    /// What is wrong.
    pub kind: CompileErrorKind,
}

/// What is wrong with a criterion that could not be compiled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompileErrorKind {
    /// The operator cannot be used on the field.
    OperatorFieldMismatch,
    /// The number of values is wrong for the operator.
    ValueCount,
    /// A value is not valid for the field, with the reason.
    InvalidValue(String),
    /// A regular expression uses look-around.
    RegexLookAround,
    /// A regular expression uses a backreference.
    RegexBackreference,
    /// A pattern compiles to more than [`REGEX_SIZE_LIMIT`] bytes.
    PatternTooLarge,
    /// A regular expression is not valid, with the parser's message.
    RegexSyntax(String),
    /// `case_sensitive` was set on a field that has no case, such as a
    /// hash, a version or a yes-or-no fact.
    CaseSensitivityNotApplicable,
    /// An option was set on a criterion it does not apply to, with the
    /// option's name and where it applies.
    OptionNotApplicable(&'static str, &'static str),
}

impl core::fmt::Display for CompileErrorKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OperatorFieldMismatch => f.write_str("the operator cannot be used on this field"),
            Self::ValueCount => f.write_str("wrong number of values for the operator"),
            Self::InvalidValue(why) => f.write_str(why),
            Self::RegexLookAround => f.write_str(
                "look-around is not supported, because the engine guarantees linear-time matching; \
                 put the positive part in a `regex` criterion and the excluded part in a `not_regex` \
                 criterion, both inside one `all`",
            ),
            Self::RegexBackreference => f.write_str(
                "backreferences are not supported, because the engine guarantees linear-time matching",
            ),
            Self::PatternTooLarge => write!(
                f,
                "the pattern compiles to more than {REGEX_SIZE_LIMIT} bytes; simplify it or split it into several values"
            ),
            Self::RegexSyntax(message) => write!(f, "invalid regular expression: {message}"),
            Self::CaseSensitivityNotApplicable => {
                f.write_str("`case_sensitive` does not apply: the field has no case to compare")
            }
            Self::OptionNotApplicable(option, applies) => {
                write!(f, "`{option}` only applies to {applies}")
            }
        }
    }
}

/// A criterion ready to be matched. Build one with
/// [`CompiledCriterion::compile`].
#[derive(Clone, Debug)]
pub struct CompiledCriterion {
    field: Field,
    negated: bool,
    /// The positive form of the operator.
    operator: Operator,
    case_sensitive: bool,
    /// `match_ads`, for `path.full`.
    match_ads: bool,
    /// `include_sub_ous`, for distinguished-name fields.
    include_sub_ous: bool,
    /// `safety_critical`: an unknown result counts towards a deny applying.
    safety_critical: bool,
    /// The `signer` options, for signer fields.
    signer: signer::SignerOpts,
    /// The [`probe_key`](crate::context::probe::probe_key) of a probed
    /// field's target (#329).
    probe: Option<String>,
    /// `arg_index`, for `process.argv` (#329).
    arg_index: Option<i16>,
    /// The library hash set it tests (#368).
    set: Option<crate::library::LibraryRef>,
    values: Values,
    /// Exact-case compiled values for path-name fields compiled with
    /// `case_sensitive == false`, used when [`PathFact::case_sensitive_dir`]
    /// forces exact case matching (#328, #360).
    exact_values: Option<Box<Values>>,
}

#[derive(Clone, Debug)]
enum Values {
    /// Digests as bytes, all of `hex_len / 2` bytes, concatenated; and the
    /// required number of hex digits.
    Hash(Box<[u8]>, usize),
    /// NFC-normalised, case-folded literals.
    Text(Vec<String>),
    /// Literal path values, for `equals` and `starts_with` on path fields.
    PathLiteral(Vec<PathValue<String>>),
    /// Wildcard patterns on path fields.
    PathWildcard(Vec<PathValue<Regex>>),
    /// Wildcards on other fields, matched against the folded fact.
    Wildcard(Vec<Regex>),
    /// Regular expressions, matched against the NFC fact.
    Regex(Vec<Regex>),
    /// Versions to compare with.
    Version(Vec<Version>),
    /// One inclusive range.
    VersionRange(Version, Version),
    /// Canonical SIDs.
    Sid(Vec<String>),
    /// Canonical SIDs and object IDs, for `member_of` on a principal set.
    Principals(Vec<String>),
    /// NFC-normalised, case-folded tags, for `member_of` on a tag set.
    Tags(Vec<String>),
    /// Session types.
    Session(Vec<SessionType>),
    /// The value a yes-or-no fact must have.
    Bool(bool),
    /// Ordered values (numbers, integrity levels, dates), with the
    /// operator in [`CompiledCriterion::operator`].
    Ordered(Vec<Ordinal>),
    /// One inclusive range of ordered values.
    OrderedRange(Ordinal, Ordinal),
    /// Canonical IP addresses, for `equals`.
    Ips(Vec<IpAddr>),
    /// Address ranges, for `ip_in_cidr` and `ip_between`.
    IpRanges(Vec<net::IpRange>),
    /// Octet patterns, for `ip_wildcard`.
    IpWildcards(Vec<net::IpWildcard>),
    /// MAC addresses, for set operators on `net.mac`.
    Macs(Vec<[u8; 6]>),
    /// Distinguished names, each split into folded components, for
    /// `user.ou` and `device.ou`.
    Dns(Vec<Vec<String>>),
    /// Days of the week.
    Weekdays(Vec<Weekday>),
    /// A time window, in minutes since midnight: `[start, end)`, wrapping
    /// midnight when `end < start`.
    TimeWindow(u16, u16),
    /// `exists` on a probed target (#329): no values.
    Exists,
    /// A library hash set (#368): the set, once the evaluator has bound
    /// it; `None` until then, or when the policy has no such set, so the
    /// criterion is unknown.
    Set(Option<crate::hashset::Digests>),
}

/// A value that can be ordered: a whole number, an integrity level or a
/// date. Values of different kinds never compare.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Ordinal {
    Number(u64),
    Level(IntegrityLevel),
    Date(Date),
}

/// A value on `path.full` or `path.directory`.
#[derive(Clone, Debug)]
struct PathValue<T> {
    /// The variable the value starts with, if any.
    variable: Option<PathVariable>,
    /// The rest of the value: normalised and folded text, or a compiled
    /// pattern. After a variable it is empty or starts with `\`.
    rest: T,
    /// Whether the value names an alternate data stream.
    names_stream: bool,
}

/// Resolves the effective case sensitivity of `c` given a policy's
/// `settings.case_sensitivity_defaults` (#328): a criterion's own
/// `case_sensitive` overrides its family default; otherwise the family default
/// applies, defaulting to `false`.
#[must_use]
pub fn effective_case_sensitive(
    c: &Criterion,
    defaults: &std::collections::BTreeMap<crate::model::CaseSensitivityFamily, bool>,
) -> bool {
    c.case_sensitive.unwrap_or_else(|| {
        c.field
            .case_family()
            .and_then(|family| defaults.get(&family).copied())
            .unwrap_or(false)
    })
}

impl CompiledCriterion {
    /// Compiles a criterion with default (case-insensitive) family defaults.
    /// See [`Self::compile_with_defaults`] to apply a policy's
    /// `settings.case_sensitivity_defaults` (#328).
    ///
    /// # Errors
    ///
    /// Returns every problem found: one for the criterion as a whole, or one
    /// per value at fault.
    pub fn compile(c: &Criterion) -> Result<Self, Vec<CompileError>> {
        Self::compile_with_defaults(c, &std::collections::BTreeMap::new())
    }

    /// Compiles a criterion using `defaults` for any criterion that does not
    /// set its own `case_sensitive` (#328). Policy validation compiles every
    /// criterion, so a validated policy always compiles. Compiling also
    /// enforces the rules that validation checks on the criterion's shape, so
    /// a criterion that was never validated cannot compile past them: the
    /// operator must fit the field, the number of values must fit the
    /// operator, values are at most [`MAX_VALUE_BYTES`] bytes, and
    /// `case_sensitive` may only be set on a field with a case
    /// ([`FieldClass::has_case`]).
    ///
    /// # Errors
    ///
    /// Returns every problem found: one for the criterion as a whole, or one
    /// per value at fault.
    pub fn compile_with_defaults(
        c: &Criterion,
        defaults: &std::collections::BTreeMap<crate::model::CaseSensitivityFamily, bool>,
    ) -> Result<Self, Vec<CompileError>> {
        let whole = |kind| vec![CompileError { value: None, kind }];
        let class = c.field.class();
        if !c.operator_fits() {
            return Err(whole(CompileErrorKind::OperatorFieldMismatch));
        }
        let (min, max) = c.value_count();
        if c.values.len() < min || c.values.len() > max {
            return Err(whole(CompileErrorKind::ValueCount));
        }
        // Checked before the default applies, so an explicit `false` is
        // rejected as well.
        if c.case_sensitive.is_some() && !class.has_case() {
            return Err(whole(CompileErrorKind::CaseSensitivityNotApplicable));
        }
        let mut options = option_problems(c);
        options.extend(signer::option_problems(c).into_iter().map(|(_, kind)| kind));
        options.extend(arg_index_out_of_range(c));
        if !options.is_empty() {
            return Err(options
                .into_iter()
                .map(|kind| CompileError { value: None, kind })
                .collect());
        }
        // Before any value is compiled, so an oversized pattern costs
        // nothing.
        let oversized: Vec<CompileError> = c
            .values
            .iter()
            .enumerate()
            .filter_map(|(i, v)| {
                value_too_long(v).map(|why| CompileError {
                    value: Some(i),
                    kind: CompileErrorKind::InvalidValue(why),
                })
            })
            .collect();
        if !oversized.is_empty() {
            return Err(oversized);
        }
        let operator = c.operator.positive();
        let case_sensitive = effective_case_sensitive(c, defaults);
        let anchored = c.anchored.unwrap_or(true);
        let values = if c.set.is_some() {
            Values::Set(None)
        } else {
            compile_values(c.field, operator, case_sensitive, anchored, &c.values)?
        };
        let exact_values = if !case_sensitive && is_path_name(c.field) && c.set.is_none() {
            Some(Box::new(compile_values(
                c.field, operator, true, anchored, &c.values,
            )?))
        } else {
            None
        };
        let probe = match (c.field.is_probe(), c.target.as_deref()) {
            (false, _) => None,
            (true, None) => {
                return Err(whole(CompileErrorKind::InvalidValue(
                    "this field needs a `target`: what to probe".to_owned(),
                )));
            }
            (true, Some(t)) => Some(
                crate::context::probe::probe_key(c.field, t, c.value_name.as_deref()).ok_or_else(
                    || {
                        let why = crate::context::probe::canonical_target(c.field, t)
                            .err()
                            .unwrap_or_default();
                        whole(CompileErrorKind::InvalidValue(why))
                    },
                )?,
            ),
        };
        Ok(Self {
            field: c.field,
            negated: !c.operator.is_positive(),
            operator,
            case_sensitive,
            match_ads: c.match_ads.unwrap_or(false),
            include_sub_ous: c.include_sub_ous.unwrap_or(false),
            safety_critical: c.safety_critical,
            signer: signer::compile_options(c),
            probe,
            arg_index: c.arg_index,
            set: c.set,
            values,
            exact_values,
        })
    }

    /// Checks one value against the criterion's field and operator, even
    /// when the operator does not fit the field or the number of values is
    /// wrong, so validation can report every bad value in one pass. This
    /// compiles the value, so a regular expression or wildcard costs its
    /// compilation. Checks that need several values together, such as the
    /// order of a `version_between` range, are left to [`Self::compile`].
    ///
    /// # Errors
    ///
    /// Returns what is wrong with the value.
    pub fn check_value(c: &Criterion, value: &str) -> Result<(), CompileErrorKind> {
        Self::check_value_with_defaults(c, value, &std::collections::BTreeMap::new())
    }

    /// Like [`Self::check_value`], applying `defaults` when `c.case_sensitive`
    /// is unset (#328).
    ///
    /// # Errors
    ///
    /// Returns what is wrong with the value.
    pub fn check_value_with_defaults(
        c: &Criterion,
        value: &str,
        defaults: &std::collections::BTreeMap<crate::model::CaseSensitivityFamily, bool>,
    ) -> Result<(), CompileErrorKind> {
        let case_sensitive = effective_case_sensitive(c, defaults);
        compile_values(
            c.field,
            c.operator.positive(),
            case_sensitive,
            c.anchored.unwrap_or(true),
            &[value.to_owned()],
        )
        .map(drop)
        .map_err(|mut errors| errors.remove(0).kind)
    }

    /// The library hash set this criterion tests (#368), if any.
    #[must_use]
    pub const fn set(&self) -> Option<crate::library::LibraryRef> {
        self.set
    }

    /// Binds the criterion's library hash set (#368) from `sets`. A set
    /// that is not there, at the pinned version, for this field, stays
    /// unbound, so the criterion is unknown. Does nothing to a criterion
    /// that tests no set.
    pub fn bind_set(&mut self, sets: &dyn crate::scope::ScopeLibrary) {
        if let (Some(r), Values::Set(slot)) = (self.set, &mut self.values) {
            *slot = sets.hash_set(&r, self.field);
        }
    }

    /// The field this criterion tests.
    #[must_use]
    pub const fn field(&self) -> Field {
        self.field
    }

    /// Whether the criterion is `safety_critical`: in a mandatory deny, an
    /// unknown result counts towards the deny applying (#32, #87).
    #[must_use]
    pub const fn safety_critical(&self) -> bool {
        self.safety_critical
    }

    /// Evaluates the criterion against one object's facts, as the whole
    /// match tree of a rule (under no `not`).
    #[must_use]
    pub fn eval(&self, facts: &ObjectFacts, ctx: &EvalContext<'_>) -> Evaluation {
        self.eval_under(facts, ctx, false)
    }

    /// Evaluates the criterion against one object's facts, in a match tree
    /// where it is under an odd number of `not` nodes if `under_not`.
    ///
    /// On a path whose volume's case folding is not known
    /// ([`PathFact::fold_unknown`], #399), a test of a name in the path is
    /// `Unknown`, with [`Note::FoldUnknown`], whenever its result would make
    /// the rule less strict: for a rule that lets the object run, trusts it
    /// or excludes it, a result that pulls the rule towards applying; for
    /// any other rule (a `deny` or `audit`), one that pulls it away. The
    /// standard table can fold apart two names the volume treats as one,
    /// or fold together two it keeps apart, so neither a match nor a miss
    /// by key is proof there.
    #[must_use]
    pub fn eval_under(
        &self,
        facts: &ObjectFacts,
        ctx: &EvalContext<'_>,
        under_not: bool,
    ) -> Evaluation {
        let mut notes = Notes::default();
        let positive = self.eval_positive(facts, ctx, &mut notes);
        let mut result = if self.negated {
            positive.not()
        } else {
            positive
        };
        if result != Tri::Unknown
            && is_path_name(self.field)
            && facts.path.as_ref().is_some_and(|p| p.fold_unknown)
        {
            // The leaf result that pulls the rule towards applying.
            let towards = Tri::from_bool(!under_not);
            let lenient = if ctx.action.needs_identity() {
                result == towards
            } else {
                result != towards
            };
            if lenient {
                notes.insert(Note::FoldUnknown);
                result = Tri::Unknown;
            }
        }
        Evaluation { result, notes }
    }

    fn eval_positive(&self, facts: &ObjectFacts, ctx: &EvalContext<'_>, notes: &mut Notes) -> Tri {
        if let Some(key) = &self.probe {
            return match ctx.context.probes.get_by_key(key) {
                Some(probe) => self.eval_probe(probe, notes),
                None => {
                    notes.insert(Note::FactMissing);
                    Tri::Unknown
                }
            };
        }
        if self.field.is_context() {
            return match ctx.context.fact(self.field) {
                Some(fact) => self.eval_context(fact, notes),
                None => {
                    notes.insert(Note::FactMissing);
                    Tri::Unknown
                }
            };
        }
        match self.field {
            field if field.is_signer() => self.eval_signers(facts.signers.as_deref(), notes),
            Field::PathFull | Field::PathDirectory | Field::PathFileName | Field::PathExtension => {
                let Some(path) = &facts.path else {
                    notes.insert(Note::FactMissing);
                    return Tri::Unknown;
                };
                let raw = self.eval_path(path, ctx, notes);
                // A path only identifies an object for a rule that lets it
                // run, trusts it or excludes it when users cannot replace
                // what is at that path.
                if raw == Tri::Match && ctx.action.needs_identity() && !path.acl_proven() {
                    notes.insert(Note::PathAclUnsafe);
                    return Tri::Unknown;
                }
                raw
            }
            Field::PathRequested => {
                let Some(path) = &facts.path else {
                    notes.insert(Note::FactMissing);
                    return Tri::Unknown;
                };
                let Some(requested) = path.requested.as_deref().filter(|s| !s.is_empty()) else {
                    notes.insert(Note::FactMissing);
                    return Tri::Unknown;
                };
                let raw = self.eval_requested_path(path, requested, ctx, notes);
                if raw == Tri::Match && ctx.action.needs_identity() && !path.acl_proven() {
                    notes.insert(Note::PathAclUnsafe);
                    return Tri::Unknown;
                }
                raw
            }
            field if field.is_path_location() => {
                let Some(path) = &facts.path else {
                    notes.insert(Note::FactMissing);
                    return Tri::Unknown;
                };
                match (path.location(field), &self.values) {
                    (crate::facts::PathLocation::Text(Some(t)), _) => self.eval_value(t, notes),
                    (crate::facts::PathLocation::Bool(Some(b)), Values::Bool(want)) => {
                        Tri::from_bool(b == *want)
                    }
                    (crate::facts::PathLocation::None, _) => Tri::NoMatch,
                    (crate::facts::PathLocation::Bool(Some(_)), _) => malformed(notes),
                    (
                        crate::facts::PathLocation::Text(None)
                        | crate::facts::PathLocation::Bool(None),
                        _,
                    ) => {
                        notes.insert(Note::FactMissing);
                        Tri::Unknown
                    }
                }
            }
            field => match facts.get(field) {
                Some(fact) => self.eval_stored(fact, notes),
                None => {
                    notes.insert(Note::FactMissing);
                    Tri::Unknown
                }
            },
        }
    }

    /// A fact about the user, device or session.
    fn eval_context(&self, fact: ContextFact<'_>, notes: &mut Notes) -> Tri {
        match (fact, &self.values) {
            (ContextFact::Bool(have), Values::Bool(want)) => Tri::from_bool(have == *want),
            (ContextFact::Session(have), Values::Session(want)) => {
                Tri::from_bool(want.contains(&have))
            }
            (ContextFact::Set(members), Values::Principals(want)) => {
                // Single-pass principal evaluation: validate and normalise each
                // member once (with a zero-copy fast path for already-canonical
                // SIDs / object IDs) while tracking matched `want` entries.
                let is_all_of = self.operator == Operator::AllOf;
                let mut unreadable = false;
                if want.len() <= 64 {
                    let all_mask = if want.len() == 64 {
                        u64::MAX
                    } else {
                        (1u64 << want.len()) - 1
                    };
                    let mut matched_mask = 0u64;
                    let check_one = |canon: &str, mask: &mut u64| {
                        let remaining = all_mask & !*mask;
                        if remaining == 0 {
                            return;
                        }
                        let mut bits = remaining;
                        while bits != 0 {
                            let idx = bits.trailing_zeros() as usize;
                            bits &= bits - 1;
                            if want[idx] == canon {
                                *mask |= 1u64 << idx;
                            }
                        }
                    };
                    let mut resume_at = members.len();
                    for (idx, member) in members.iter().enumerate() {
                        if crate::context::is_canonical_principal(member) {
                            check_one(member, &mut matched_mask);
                        } else {
                            resume_at = idx;
                            break;
                        }
                    }
                    if resume_at < members.len() {
                        scratch::with_buffer(|canon| {
                            for member in &members[resume_at..] {
                                if crate::context::is_canonical_principal(member) {
                                    check_one(member, &mut matched_mask);
                                } else {
                                    canon.clear();
                                    if normalize_principal_into(member, canon) {
                                        check_one(canon, &mut matched_mask);
                                    } else {
                                        unreadable = true;
                                    }
                                }
                            }
                        });
                    }
                    if unreadable {
                        notes.insert(Note::FactMalformed);
                    }
                    if is_all_of {
                        if matched_mask == all_mask {
                            Tri::Match
                        } else if unreadable {
                            Tri::Unknown
                        } else {
                            Tri::NoMatch
                        }
                    } else if matched_mask != 0 {
                        Tri::Match
                    } else if want.is_empty() || !unreadable {
                        Tri::NoMatch
                    } else {
                        Tri::Unknown
                    }
                } else {
                    scratch::with_buffer(|canon| {
                        for member in members {
                            if !crate::context::is_canonical_principal(member) {
                                canon.clear();
                                unreadable |= !normalize_principal_into(member, canon);
                            }
                        }
                        if unreadable {
                            notes.insert(Note::FactMalformed);
                        }
                        let mut held = |w: &String| {
                            let found = members.iter().any(|member| {
                                if crate::context::is_canonical_principal(member) {
                                    member == w
                                } else {
                                    canon.clear();
                                    normalize_principal_into(member, canon) && canon == w
                                }
                            });
                            if found {
                                Tri::Match
                            } else if unreadable {
                                Tri::Unknown
                            } else {
                                Tri::NoMatch
                            }
                        };
                        if is_all_of {
                            want.iter().map(&mut held).fold(Tri::Match, Tri::and)
                        } else {
                            want.iter().map(&mut held).fold(Tri::NoMatch, Tri::or)
                        }
                    })
                }
            }
            (ContextFact::Set(members), Values::Tags(want)) => {
                if want.len() <= 64 {
                    let all_mask = if want.len() == 64 {
                        u64::MAX
                    } else {
                        (1u64 << want.len()) - 1
                    };
                    let mut matched_mask = 0u64;
                    let is_all_of = self.operator == Operator::AllOf;
                    for member in members {
                        let remaining = all_mask & !matched_mask;
                        if remaining == 0 {
                            break;
                        }
                        with_folded(member, self.case_sensitive, |folded| {
                            let mut bits = remaining;
                            while bits != 0 {
                                let idx = bits.trailing_zeros() as usize;
                                bits &= bits - 1;
                                if want[idx] == folded {
                                    matched_mask |= 1u64 << idx;
                                }
                            }
                        });
                        if !is_all_of && matched_mask != 0 {
                            break;
                        }
                    }
                    let positive = if is_all_of {
                        matched_mask == all_mask
                    } else {
                        matched_mask != 0
                    };
                    Tri::from_bool(positive)
                } else {
                    self.set_test(want.iter().map(|w| {
                        members
                            .iter()
                            .any(|m| with_folded(m, self.case_sensitive, |m| m == w))
                    }))
                }
            }
            (ContextFact::Number(n), _) => self.ordered(Ordinal::Number(n)),
            (ContextFact::Level(l), _) => self.ordered(Ordinal::Level(l)),
            (ContextFact::Date(d), _) => self.ordered(Ordinal::Date(d)),
            (ContextFact::Ip(ip), _) => Tri::from_bool(self.ip_matches(ip)),
            (ContextFact::Ips(ips), Values::Ips(want)) if self.operator.is_set() => {
                let have: Vec<IpAddr> = ips.iter().map(|ip| net::canonical(*ip)).collect();
                self.set_test(want.iter().map(|w| have.contains(w)))
            }
            // A network test of a set of addresses: any address may match.
            (ContextFact::Ips(ips), _) => Tri::from_bool(ips.iter().any(|ip| self.ip_matches(*ip))),
            (ContextFact::Macs(macs), Values::Macs(want)) => {
                self.set_test(want.iter().map(|w| macs.contains(w)))
            }
            (ContextFact::Weekday(day), Values::Weekdays(want)) => {
                Tri::from_bool(want.contains(&day))
            }
            (ContextFact::Minute(m), Values::TimeWindow(start, end)) => {
                Tri::from_bool(if start < end {
                    *start <= m && m < *end
                } else {
                    // The window wraps midnight.
                    m >= *start || m < *end
                })
            }
            (ContextFact::Text(dn), Values::Dns(want)) => match dn_components(dn) {
                // The object's own name is its first component; the unit it
                // is in is the rest.
                Some(have) if have.len() >= 2 => {
                    let unit = &have[1..];
                    Tri::from_bool(want.iter().any(|w| {
                        if self.include_sub_ous {
                            unit.len() >= w.len() && unit.ends_with(w)
                        } else {
                            unit == w.as_slice()
                        }
                    }))
                }
                _ => {
                    notes.insert(Note::FactMalformed);
                    Tri::Unknown
                }
            },
            (ContextFact::Text(fact), Values::Sid(want)) => scratch::with_buffer(|have| {
                if normalize_sid_into(fact, have) {
                    Tri::from_bool(want.iter().any(|w| w == have))
                } else {
                    notes.insert(Note::FactMalformed);
                    Tri::Unknown
                }
            }),
            (ContextFact::Names(account, upn), _) => {
                let mut result = Tri::NoMatch;
                for form in [account, upn] {
                    if result == Tri::Match {
                        break;
                    }
                    result = result.or(match form {
                        Some(name) => self.eval_value(name, notes),
                        None => {
                            notes.insert(Note::FactMissing);
                            Tri::Unknown
                        }
                    });
                }
                result
            }
            (ContextFact::Text(fact), _) => self.eval_value(fact, notes),
            (ContextFact::Args(args), _) => match self.arg_index {
                // A position: no argument there is nothing to compare, so no
                // comparison holds, and its negation does.
                Some(i) => match crate::context::cmdline::arg_at(args, i) {
                    Some(arg) => self.eval_value(arg, notes),
                    None => Tri::NoMatch,
                },
                // Any argument after the program name.
                None => args
                    .iter()
                    .skip(1)
                    .map(|a| self.eval_value(a, notes))
                    .fold(Tri::NoMatch, Tri::or),
            },
            (ContextFact::TextList(items), _) => items
                .iter()
                .map(|item| self.eval_value(item, notes))
                .fold(Tri::NoMatch, Tri::or),
            (ContextFact::Ancestors(proc_ctx, attr), _) => {
                let mut result = Tri::NoMatch;
                if !proc_ctx.ancestors.is_empty() {
                    for ancestor in proc_ctx
                        .ancestors
                        .iter()
                        .take(crate::context::MAX_ANCESTOR_DEPTH)
                    {
                        if let Some(v) = ancestor.attr(attr) {
                            result = result.or(self.eval_value(v, notes));
                        }
                    }
                }
                for ancestor in [&proc_ctx.parent, &proc_ctx.grandparent, &proc_ctx.creator] {
                    if let Some(v) = ancestor.attr(attr) {
                        result = result.or(self.eval_value(v, notes));
                    }
                }
                result
            }
            // A fact of another shape than the field's values: the
            // collector produced something this field does not hold.
            _ => {
                notes.insert(Note::FactMalformed);
                Tri::Unknown
            }
        }
    }

    /// What the agent found at a probed target (#329). The operator is
    /// positive here; `eval` negates it.
    fn eval_probe(&self, probe: &crate::context::Probe, notes: &mut Notes) -> Tri {
        use crate::context::Probe;
        match (probe, &self.values) {
            // The budget ran out before the agent looked: unknown, and so
            // is every negation (ADR 0018).
            (Probe::TimedOut, _) => {
                notes.insert(Note::ConditionTimeout);
                Tri::Unknown
            }
            (Probe::Absent, Values::Exists) => Tri::NoMatch,
            (_, Values::Exists) => Tri::Match,
            // Nothing to compare: no comparison holds, so its negation does.
            (Probe::Absent, _) => Tri::NoMatch,
            (Probe::Number(n), Values::Ordered(_) | Values::OrderedRange(..)) => {
                self.ordered(Ordinal::Number(*n))
            }
            (Probe::Text(t), Values::Ordered(_) | Values::OrderedRange(..)) => match number(t) {
                Some(n) => self.ordered(Ordinal::Number(n)),
                None => malformed(notes),
            },
            (Probe::Number(n), _) => scratch::with_buffer(|text| {
                use core::fmt::Write as _;
                text.clear();
                let _ = write!(text, "{n}");
                self.eval_value(text, notes)
            }),
            (Probe::Text(t), _) => self.eval_value(t, notes),
            // A key, file or folder has no value, and a binary value none
            // this can compare.
            (Probe::Present | Probe::Other, _) => malformed(notes),
        }
    }

    /// A fact stored in [`ObjectFacts`] by field: a number, a yes-or-no
    /// fact or a GUID is read from its text first (#328), and text that is
    /// not one is malformed, so unknown; anything else is a hash, text or
    /// version fact.
    fn eval_stored(&self, fact: &str, notes: &mut Notes) -> Tri {
        // A type the classifier could not tell is not known (#328).
        if matches!(
            self.field,
            Field::MetaDetectedType | Field::MetaExtensionType
        ) && (fact.is_empty() || fact.eq_ignore_ascii_case("unknown"))
        {
            notes.insert(Note::FactMissing);
            return Tri::Unknown;
        }
        match self.field.class() {
            FieldClass::Number => match number(fact) {
                Some(n) => self.ordered(Ordinal::Number(n)),
                None => malformed(notes),
            },
            FieldClass::Bool => match (fact, &self.values) {
                ("true", Values::Bool(want)) => Tri::from_bool(*want),
                ("false", Values::Bool(want)) => Tri::from_bool(!*want),
                _ => malformed(notes),
            },
            FieldClass::Guid => match (canonical_guid(fact), &self.values) {
                (Some(have), Values::Text(want)) => Tri::from_bool(want.contains(&have)),
                _ => malformed(notes),
            },
            _ => self.eval_value(fact, notes),
        }
    }

    /// Runs `f` with `fact` folded as this criterion's field compares it:
    /// as NTFS compares names on a path field ([`fold_path`]), otherwise
    /// with NFC and the simple upper-case mapping ([`fold`]).
    fn with_fact_folded_as<R>(&self, fact: &str, exact: bool, f: impl FnOnce(&str) -> R) -> R {
        if is_path_name(self.field) {
            with_path_folded(fact, exact, f)
        } else {
            with_folded(fact, exact, f)
        }
    }

    /// The compiled values to match against: exact-case values when a
    /// case-sensitive directory forces exact matching on a folded criterion.
    fn path_values(&self, exact: bool) -> &Values {
        if exact && !self.case_sensitive {
            self.exact_values.as_deref().unwrap_or(&self.values)
        } else {
            &self.values
        }
    }

    /// A hash, text or version fact.
    fn eval_value(&self, fact: &str, notes: &mut Notes) -> Tri {
        self.eval_value_with(fact, &self.values, self.case_sensitive, notes)
    }

    /// A hash, text or version fact, using an explicit `values` set and
    /// `exact` case sensitivity (used to force exact case in case-sensitive
    /// directories).
    fn eval_value_with(&self, fact: &str, values: &Values, exact: bool, notes: &mut Notes) -> Tri {
        match values {
            Values::Hash(values, hex_len) => {
                // A malformed digest is a fault in whoever computed it, not
                // evidence that the object differs.
                let mut have = [0u8; 64];
                let Some(have) = have.get_mut(..hex_len / 2) else {
                    notes.insert(Note::FactMalformed);
                    return Tri::Unknown;
                };
                if fact.len() != *hex_len || anchor::decode_hex_into(fact, have).is_none() {
                    notes.insert(Note::FactMalformed);
                    return Tri::Unknown;
                }
                Tri::from_bool(values.chunks_exact(have.len()).any(|v| v == have))
            }
            Values::Set(set) => {
                let Some(set) = set else {
                    notes.insert(Note::SetUnresolved);
                    return Tri::Unknown;
                };
                match set.contains_hex(fact) {
                    Some(found) => Tri::from_bool(found),
                    None => {
                        notes.insert(Note::FactMalformed);
                        Tri::Unknown
                    }
                }
            }
            Values::Version(values) => match version_fact(fact, notes) {
                Some(have) => Tri::from_bool(values.iter().any(|want| match self.operator {
                    Operator::VersionGt => have > *want,
                    Operator::VersionGe => have >= *want,
                    Operator::VersionLt => have < *want,
                    Operator::VersionLe => have <= *want,
                    // `equals` and `version_eq`.
                    _ => have == *want,
                })),
                None => Tri::Unknown,
            },
            Values::VersionRange(min, max) => match version_fact(fact, notes) {
                Some(have) => Tri::from_bool(*min <= have && have <= *max),
                None => Tri::Unknown,
            },
            // A name in a path is matched as the volume stores it, with no
            // NFC (#399).
            Values::Regex(patterns) if is_path_name(self.field) => {
                Tri::from_bool(patterns.iter().any(|p| p.is_match(fact)))
            }
            Values::Regex(patterns) => with_nfc(fact, |text| {
                Tri::from_bool(patterns.iter().any(|p| p.is_match(text)))
            }),
            Values::Wildcard(patterns) => self.with_fact_folded_as(fact, exact, |text| {
                Tri::from_bool(patterns.iter().any(|p| p.is_match(text)))
            }),
            Values::Text(values) => self.with_fact_folded_as(fact, exact, |fact| {
                Tri::from_bool(values.iter().any(|v| self.text_op(fact, v)))
            }),
            // Only built for path fields, which `eval_path_form` handles,
            // and for context fields, which `eval_context` handles.
            Values::PathLiteral(_)
            | Values::PathWildcard(_)
            | Values::Sid(_)
            | Values::Principals(_)
            | Values::Tags(_)
            | Values::Session(_)
            | Values::Bool(_)
            | Values::Ordered(_)
            | Values::OrderedRange(..)
            | Values::Ips(_)
            | Values::IpRanges(_)
            | Values::IpWildcards(_)
            | Values::Macs(_)
            | Values::Dns(_)
            | Values::Weekdays(_)
            | Values::TimeWindow(..)
            | Values::Exists => {
                notes.insert(Note::FactMalformed);
                Tri::Unknown
            }
        }
    }

    /// A set operator: `member_of` and `any_of` match if any value is in
    /// the set, `all_of` if every value is.
    fn set_test(&self, held: impl Iterator<Item = bool>) -> Tri {
        let mut held = held;
        Tri::from_bool(if self.operator == Operator::AllOf {
            held.all(|h| h)
        } else {
            held.any(|h| h)
        })
    }

    /// An ordered comparison of a number, an integrity level or a date.
    fn ordered(&self, have: Ordinal) -> Tri {
        let ok = match &self.values {
            Values::Ordered(want) => want.iter().any(|w| {
                // Values of another kind never compare; compilation only
                // builds values of the field's kind.
                core::mem::discriminant(w) == core::mem::discriminant(&have)
                    && match self.operator {
                        Operator::Gt => have > *w,
                        Operator::Ge => have >= *w,
                        Operator::Lt => have < *w,
                        Operator::Le => have <= *w,
                        _ => have == *w,
                    }
            }),
            Values::OrderedRange(min, max) => {
                core::mem::discriminant(min) == core::mem::discriminant(&have)
                    && *min <= have
                    && have <= *max
            }
            _ => return Tri::Unknown,
        };
        Tri::from_bool(ok)
    }

    /// Whether one address passes a network or equality test.
    fn ip_matches(&self, ip: IpAddr) -> bool {
        let ip = net::canonical(ip);
        match &self.values {
            Values::Ips(want) => want.contains(&ip),
            Values::IpRanges(ranges) => ranges.iter().any(|r| r.contains(ip)),
            Values::IpWildcards(patterns) => patterns.iter().any(|p| p.matches(ip)),
            _ => false,
        }
    }

    /// A text operator on folded text.
    fn text_op(&self, fact: &str, value: &str) -> bool {
        match self.operator {
            Operator::StartsWith => fact.starts_with(value),
            Operator::EndsWith => fact.ends_with(value),
            Operator::Contains => fact.contains(value),
            _ => fact == value,
        }
    }

    fn eval_path(&self, path: &PathFact, ctx: &EvalContext<'_>, notes: &mut Notes) -> Tri {
        if path.short_name_unresolved {
            notes.insert(Note::ShortNameUnresolved);
            return Tri::Unknown;
        }
        if !path.path.is_resolved() {
            notes.insert(Note::PathUnresolved);
            return Tri::Unknown;
        }
        let exact = self.case_sensitive || path.case_sensitive_dir;
        let bases = PathBases {
            configured: ctx.variables,
            media: path.media_mount.as_ref(),
        };
        let mut result = self.eval_path_form(&path.path, exact, bases, notes);
        if let Some(alias) = path.alias.as_ref().filter(|a| a.is_resolved()) {
            result = result.or(self.eval_path_form(alias, exact, bases, notes));
        }
        result
    }

    /// Evaluates `path.requested` (#559) against the caller's pre-resolution
    /// requested path without ever falling back to `path.path`.
    fn eval_requested_path(
        &self,
        path: &PathFact,
        requested: &str,
        ctx: &EvalContext<'_>,
        notes: &mut Notes,
    ) -> Tri {
        if path.short_name_unresolved {
            notes.insert(Note::ShortNameUnresolved);
            return Tri::Unknown;
        }
        let norm =
            palisade_core::path::normalize_with(requested, &palisade_core::path::VolumeMap::new());
        if !norm.is_resolved() {
            notes.insert(Note::PathUnresolved);
            return Tri::Unknown;
        }
        let exact = self.case_sensitive || path.case_sensitive_dir;
        let bases = PathBases {
            configured: ctx.variables,
            media: path.media_mount.as_ref(),
        };
        let fact_stream = norm.stream().is_some();
        self.eval_path_text(norm.as_str(), fact_stream, exact, bases, notes)
    }

    /// One spelling of the object's path.
    fn eval_path_form(
        &self,
        path: &NormalizedPath,
        exact: bool,
        bases: PathBases<'_>,
        notes: &mut Notes,
    ) -> Tri {
        // A bare root (`C:\`) has no file name and no parent directory: a
        // test of either is unknown, so its negation cannot match.
        let bare_root = path.file_name().is_none();
        if bare_root && self.field != Field::PathFull {
            notes.insert(Note::FactMissing);
            return Tri::Unknown;
        }
        let raw = match self.field {
            // A file with no extension has the empty extension.
            Field::PathFileName => {
                return self.eval_value_with(
                    path.file_name().unwrap_or(""),
                    self.path_values(exact),
                    exact,
                    notes,
                );
            }
            Field::PathExtension => {
                return self.eval_value_with(
                    path.extension().unwrap_or(""),
                    self.path_values(exact),
                    exact,
                    notes,
                );
            }
            Field::PathDirectory => path.directory().unwrap_or(""),
            _ => path.as_str(),
        };
        // Only `path.full` can name a stream; on `path.directory` no value
        // or fact names one.
        let fact_stream = self.field == Field::PathFull && path.stream().is_some();
        // With `match_ads`, a value that names no stream also matches the
        // streams of a file it matches: it is tested against the file.
        if fact_stream && self.match_ads {
            let mut result = self.eval_path_text(path.as_str(), true, exact, bases, notes);
            if result != Tri::Match {
                result = result.or(self.eval_path_text(
                    path.without_stream(),
                    false,
                    exact,
                    bases,
                    notes,
                ));
            }
            return result;
        }
        self.eval_path_text(raw, fact_stream, exact, bases, notes)
    }

    /// A path test of `raw` (the whole path, or for `path.directory` the
    /// directory), which is a stream if `fact_stream`.
    fn eval_path_text(
        &self,
        raw: &str,
        fact_stream: bool,
        exact: bool,
        bases: PathBases<'_>,
        notes: &mut Notes,
    ) -> Tri {
        let values = self.path_values(exact);
        match values {
            Values::PathLiteral(values) => with_path_folded(raw, exact, |fact| {
                let mut result = Tri::NoMatch;
                for value in values {
                    // On `path.full`, a value that names a stream only
                    // matches streams, and one that does not only matches
                    // files.
                    if value.names_stream != fact_stream {
                        continue;
                    }
                    result =
                        result.or(self.with_base(value.variable, exact, bases, notes, |base| {
                            let (want_base, want_rest) = joined(base, &value.rest);
                            match self.operator {
                                Operator::StartsWith => strip_joined(fact, want_base, want_rest)
                                    .is_some_and(|rest| {
                                        rest.is_empty()
                                            || rest.starts_with('\\')
                                            || joined_ends_with_separator(want_base, want_rest)
                                    }),
                                _ => strip_joined(fact, want_base, want_rest)
                                    .is_some_and(str::is_empty),
                            }
                        }));
                }
                result
            }),
            Values::PathWildcard(values) => with_path_folded(raw, exact, |fact| {
                let mut result = Tri::NoMatch;
                for value in values {
                    if value.names_stream != fact_stream {
                        continue;
                    }
                    result =
                        result.or(self.with_base(value.variable, exact, bases, notes, |base| {
                            fact.strip_prefix(base).is_some_and(|rest| {
                                // A drive root (`C:\`) is the variable itself.
                                let rest = if rest == "\\" && base.len() == 2 && base.ends_with(':')
                                {
                                    ""
                                } else {
                                    rest
                                };
                                value.rest.is_match(rest)
                            })
                        }));
                }
                result
            }),
            // A regular expression cannot say whether it names a stream, so
            // on `path.full` it never matches one.
            Values::Regex(_) if fact_stream => Tri::NoMatch,
            // Text tests on `path.full` only count values that name a
            // stream when the fact is one, and only values that do not when
            // it is not.
            Values::Text(values)
                if matches!(self.field, Field::PathFull | Field::PathRequested) =>
            {
                with_path_folded(raw, exact, |fact| {
                    Tri::from_bool(
                        values
                            .iter()
                            .any(|v| names_stream(v) == fact_stream && self.text_op(fact, v)),
                    )
                })
            }
            _ => self.eval_value_with(raw, values, exact, notes),
        }
    }

    /// Runs `test` with the folded expansion of `variable` (without a
    /// trailing separator), or with `""` when there is no variable. Matches
    /// if any expansion passes; `Unknown` if the variable has no value.
    fn with_base(
        &self,
        variable: Option<PathVariable>,
        exact: bool,
        bases: PathBases<'_>,
        notes: &mut Notes,
        test: impl Fn(&str) -> bool,
    ) -> Tri {
        let Some(variable) = variable else {
            return Tri::from_bool(test(""));
        };
        if let Some(media) = bases.media
            && matches!(variable, PathVariable::Removable | PathVariable::Hot)
        {
            let applies = if variable == PathVariable::Removable {
                media.removable
            } else {
                media.hot
            };
            match (media.root.as_deref(), applies) {
                (Some(root), Some(true)) => {
                    return Tri::from_bool(with_path_folded(
                        root.trim_end_matches('\\'),
                        exact,
                        &test,
                    ));
                }
                (Some(_), Some(false)) => return Tri::NoMatch,
                _ => {
                    notes.insert(Note::UnknownVariable);
                    return Tri::Unknown;
                }
            }
        }
        let bases = bases.configured.get(variable);
        if bases.is_empty() {
            notes.insert(Note::UnknownVariable);
            return Tri::Unknown;
        }
        Tri::from_bool(
            bases
                .iter()
                .any(|base| with_path_folded(base.as_str().trim_end_matches('\\'), exact, &test)),
        )
    }
}

#[derive(Clone, Copy)]
struct PathBases<'a> {
    configured: &'a PathVariables,
    media: Option<&'a crate::facts::MediaMount>,
}

/// Whether a text value on a path names a stream: its last component (the
/// text after the last `\`) contains a `:`. A value that is only a drive
/// (`C:`) names none, and neither does `:\Program Files\`; `a.txt:s` and
/// `a:payload` do.
fn names_stream(v: &str) -> bool {
    let last = v.rsplit('\\').next().unwrap_or(v);
    let b = v.as_bytes();
    let only_drive = b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
    !only_drive && last.contains(':')
}

/// `base` followed by `rest`, keeping the separator of a drive root (`C:`
/// and `""` give `C:\`), as two parts, so it is never built.
fn joined<'a>(base: &'a str, rest: &'a str) -> (&'a str, &'a str) {
    if rest.is_empty() && base.len() == 2 && base.ends_with(':') {
        (base, "\\")
    } else {
        (base, rest)
    }
}

/// `fact` without the joined prefix `base` `rest`, if it starts with it.
fn strip_joined<'a>(fact: &'a str, base: &str, rest: &str) -> Option<&'a str> {
    fact.strip_prefix(base)?.strip_prefix(rest)
}

/// Whether the joined text `base` `rest` ends with `\`.
fn joined_ends_with_separator(base: &str, rest: &str) -> bool {
    if rest.is_empty() {
        base.ends_with('\\')
    } else {
        rest.ends_with('\\')
    }
}

/// Every option of a criterion that does not apply to it, in field order:
/// each option only applies to some fields and operators. `safety_critical`
/// depends on the rule set, so validation checks it separately.
/// Validation reports the same.
pub(crate) fn option_problems(c: &Criterion) -> Vec<CompileErrorKind> {
    let mut out = Vec::new();
    if c.anchored.is_some() && !c.operator.is_regex() {
        out.push(CompileErrorKind::OptionNotApplicable(
            "anchored",
            "`regex` and `not_regex`",
        ));
    }
    if c.match_ads.is_some() && !(c.field == Field::PathFull && c.operator.is_positive()) {
        out.push(CompileErrorKind::OptionNotApplicable(
            "match_ads",
            "positive tests of `path.full`",
        ));
    }
    if c.include_sub_ous.is_some() && c.field.class() != FieldClass::DistinguishedName {
        out.push(CompileErrorKind::OptionNotApplicable(
            "include_sub_ous",
            "`user.ou` and `device.ou`",
        ));
    }
    if c.target.is_some() && !c.field.is_probe() {
        out.push(CompileErrorKind::OptionNotApplicable(
            "target",
            "`env.var`, `reg.key`, `reg.value`, `fs.file` and `fs.folder`",
        ));
    }
    if c.evaluate.is_some() && !c.field.is_probe() {
        out.push(CompileErrorKind::OptionNotApplicable(
            "evaluate",
            "`env.*`, `reg.*` and `fs.*` fields",
        ));
    }
    if c.arg_index.is_some() && c.field != Field::ProcessArgv {
        out.push(CompileErrorKind::OptionNotApplicable(
            "arg_index",
            "`process.argv`",
        ));
    }
    if c.set.is_some() && !crate::hashset::field_allowed(c.field) {
        out.push(CompileErrorKind::OptionNotApplicable(
            "set",
            "`member_of` and `not_member_of` on `hash.sha256`, `hash.authenticode_sha256`, `hash.page_sha256` and `hash.msi_fuzzy_sha256`",
        ));
    }
    if c.value_name.is_some() && c.field != Field::RegValue {
        out.push(CompileErrorKind::OptionNotApplicable(
            "value_name",
            "`reg.value`",
        ));
    }
    out
}

/// Why a criterion's `arg_index` is out of range, if it is: past
/// [`MAX_ARG_INDEX`](crate::context::cmdline::MAX_ARG_INDEX) either way.
/// The schema states the range; this enforces it, so a policy the schema
/// rejects is never accepted. Validation reports the same.
pub(crate) fn arg_index_out_of_range(c: &Criterion) -> Option<CompileErrorKind> {
    use crate::context::cmdline::MAX_ARG_INDEX;
    let i = c.arg_index?;
    (!(-MAX_ARG_INDEX..=MAX_ARG_INDEX).contains(&i)).then(|| {
        CompileErrorKind::InvalidValue(format!(
            "`arg_index` is {i}; it must be between -{MAX_ARG_INDEX} and {MAX_ARG_INDEX}"
        ))
    })
}

/// Why a criterion value is too long, if it is: more than
/// [`MAX_VALUE_BYTES`] bytes. Validation reports the same message.
pub(crate) fn value_too_long(value: &str) -> Option<String> {
    (value.len() > MAX_VALUE_BYTES).then(|| {
        format!(
            "{} bytes; at most {MAX_VALUE_BYTES} are allowed",
            value.len()
        )
    })
}

/// Compiles the values of a criterion whose operator fits its field.
fn compile_values(
    field: Field,
    operator: Operator,
    case_sensitive: bool,
    anchored: bool,
    values: &[String],
) -> Result<Values, Vec<CompileError>> {
    fn each<T>(
        values: &[String],
        f: impl Fn(&str) -> Result<T, CompileErrorKind>,
    ) -> Result<Vec<T>, Vec<CompileError>> {
        let mut out = Vec::with_capacity(values.len());
        let mut errors = Vec::new();
        for (i, v) in values.iter().enumerate() {
            match f(v) {
                Ok(t) => out.push(t),
                Err(kind) => errors.push(CompileError {
                    value: Some(i),
                    kind,
                }),
            }
        }
        if errors.is_empty() {
            Ok(out)
        } else {
            Err(errors)
        }
    }
    let invalid = |why: &str| CompileErrorKind::InvalidValue(why.to_owned());

    Ok(match field.class() {
        FieldClass::Hash { hex_len } => {
            let byte_len = hex_len / 2;
            let mut out = Vec::with_capacity(values.len().saturating_mul(byte_len));
            let mut errors = Vec::new();
            for (index, v) in values.iter().enumerate() {
                let raw = v
                    .strip_prefix("0x")
                    .or_else(|| v.strip_prefix("0X"))
                    .unwrap_or(v);
                let start = out.len();
                out.resize(start + byte_len, 0);
                if raw.len() != hex_len || anchor::decode_hex_into(raw, &mut out[start..]).is_none()
                {
                    out.truncate(start);
                    errors.push(CompileError {
                        value: Some(index),
                        kind: CompileErrorKind::InvalidValue(format!(
                            "expected {hex_len} hexadecimal digits, optionally after `0x`"
                        )),
                    });
                }
            }
            if !errors.is_empty() {
                return Err(errors);
            }
            Values::Hash(out.into_boxed_slice(), hex_len)
        }
        FieldClass::Digest => Values::Text(each(values, |v| match normalize_hex(v) {
            Some(hex) if matches!(hex.len(), 40 | 64 | 96 | 128) => Ok(hex),
            _ => Err(invalid(
                "expected 40, 64, 96 or 128 hexadecimal digits (a SHA-1 to SHA-512 digest), optionally after `0x`",
            )),
        })?),
        FieldClass::Guid => Values::Text(each(values, |v| {
            canonical_guid(v).ok_or_else(|| {
                invalid("expected a GUID such as `{12345678-9ABC-DEF0-1234-56789ABCDEF0}`, with or without braces")
            })
        })?),
        FieldClass::OidSet => Values::Tags(each(values, |v| {
            signer::canonical_oid(v).ok_or_else(|| {
                invalid("expected an object identifier in dotted form, such as `1.3.6.1.5.5.7.3.3`")
            })
        })?),
        FieldClass::Version => {
            let versions = each(values, |v| {
                Version::parse_strict(v).ok_or_else(|| {
                    invalid(
                        "expected a version of 1 to 4 dot-separated numbers, each at most 65535",
                    )
                })
            })?;
            match (operator, versions.as_slice()) {
                (Operator::VersionBetween, [min, max]) => {
                    if min > max {
                        return Err(vec![CompileError {
                            value: Some(1),
                            kind: CompileErrorKind::InvalidValue(format!(
                                "the maximum {max} is below the minimum {min}"
                            )),
                        }]);
                    }
                    Values::VersionRange(*min, *max)
                }
                _ => Values::Version(versions),
            }
        }
        FieldClass::Sid => Values::Sid(each(values, |v| {
            normalize_sid(v).ok_or_else(|| invalid("expected a SID, such as `S-1-5-32-544`"))
        })?),
        FieldClass::PrincipalSet => Values::Principals(each(values, |v| {
            normalize_principal(v).ok_or_else(|| {
                invalid(
                    "expected a SID, such as `S-1-5-32-544`, or a directory object ID, such as `00000000-0000-0000-0000-000000000000`",
                )
            })
        })?),
        FieldClass::TagSet => Values::Tags(each(values, |v| Ok(fold(v, case_sensitive)))?),
        FieldClass::SessionType => Values::Session(each(values, |v| {
            SessionType::from_name(v).ok_or_else(|| {
                invalid("expected one of `console`, `rdp`, `remote_shell`, `service`, `batch`, `network`")
            })
        })?),
        // The operator alone says what the fact must be; the number of
        // values (none) is checked with the operator.
        FieldClass::Bool => Values::Bool(operator == Operator::IsTrue),
        // `exists` and `not_exists` (#329), with no values.
        FieldClass::Presence | FieldClass::ProbeValue if operator == Operator::Exists => {
            Values::Exists
        }
        // A registry number is compared as a number.
        FieldClass::ProbeValue if operator.is_ordered() => {
            let parsed = each(values, |v| {
                number(v).map(Ordinal::Number).ok_or_else(|| {
                    invalid("expected a whole number from 0 to 18446744073709551615, in decimal")
                })
            })?;
            match (operator, parsed.as_slice()) {
                (Operator::Between, [min, max]) if min > max => {
                    return Err(vec![CompileError {
                        value: Some(1),
                        kind: invalid("the maximum is below the minimum"),
                    }]);
                }
                (Operator::Between, [min, max]) => Values::OrderedRange(*min, *max),
                _ => Values::Ordered(parsed),
            }
        }
        FieldClass::Number | FieldClass::IntegrityLevel | FieldClass::Date => {
            let parse = |v: &str| -> Result<Ordinal, CompileErrorKind> {
                match field.class() {
                    FieldClass::Number => number(v)
                        .map(Ordinal::Number)
                        .ok_or_else(|| invalid("expected a whole number from 0 to 18446744073709551615, in decimal")),
                    FieldClass::IntegrityLevel => IntegrityLevel::from_name(v)
                        .map(Ordinal::Level)
                        .ok_or_else(|| invalid("expected one of `untrusted`, `low`, `medium`, `medium_plus`, `high`, `system`, `protected`")),
                    _ => Date::parse(v)
                        .map(Ordinal::Date)
                        .ok_or_else(|| invalid("expected a date as `YYYY-MM-DD`")),
                }
            };
            let parsed = each(values, parse)?;
            match (operator, parsed.as_slice()) {
                (Operator::Between | Operator::DateBetween, [min, max]) => {
                    if min > max {
                        return Err(vec![CompileError {
                            value: Some(1),
                            kind: invalid("the maximum is below the minimum"),
                        }]);
                    }
                    Values::OrderedRange(*min, *max)
                }
                _ => Values::Ordered(parsed),
            }
        }
        FieldClass::Ip | FieldClass::IpSet => match operator {
            Operator::IpInCidr => Values::IpRanges(each(values, |v| {
                net::IpRange::parse_cidr(v).map_err(CompileErrorKind::InvalidValue)
            })?),
            Operator::IpBetween => Values::IpRanges(each(values, |v| {
                net::IpRange::parse_range(v).map_err(CompileErrorKind::InvalidValue)
            })?),
            Operator::IpWildcard => Values::IpWildcards(each(values, |v| {
                net::IpWildcard::parse(v).map_err(CompileErrorKind::InvalidValue)
            })?),
            _ => Values::Ips(each(values, |v| {
                net::parse_ip(v).ok_or_else(|| invalid("expected an IPv4 or IPv6 address"))
            })?),
        },
        FieldClass::MacSet => Values::Macs(each(values, |v| {
            net::parse_mac(v)
                .ok_or_else(|| invalid("expected a MAC address, such as `aa:bb:cc:01:02:03`"))
        })?),
        FieldClass::NameSet => Values::Tags(each(values, |v| Ok(fold(v, case_sensitive)))?),
        FieldClass::DistinguishedName => Values::Dns(each(values, |v| {
            dn_components(v).ok_or_else(|| {
                invalid("expected a distinguished name, such as `OU=Finance,DC=corp,DC=example`")
            })
        })?),
        FieldClass::Weekday => Values::Weekdays(each(values, |v| {
            Weekday::from_name(v).ok_or_else(|| invalid("expected one of `mon` to `sun`"))
        })?),
        FieldClass::TimeOfDay => {
            let minutes = each(values, |v| {
                parse_time_of_day(v).ok_or_else(|| {
                    invalid("expected a time of day as `HH:MM`, from `00:00` to `23:59`")
                })
            })?;
            match minutes.as_slice() {
                [start, end] if start == end => {
                    return Err(vec![CompileError {
                        value: Some(1),
                        kind: invalid("the window is empty: the end equals the start"),
                    }]);
                }
                [start, end] => Values::TimeWindow(*start, *end),
                // One value on its own, from `check_value`: the number of
                // values is checked with the operator.
                _ => Values::TimeWindow(0, 1),
            }
        }
        _ if operator == Operator::Regex => Values::Regex(each(values, |v| {
            compile_regex(&v.nfc().collect::<String>(), case_sensitive, anchored)
        })?),
        FieldClass::Path => match operator {
            Operator::Wildcard => Values::PathWildcard(each(values, |v| {
                let (variable, text, names_stream) = path_value(v, true)?;
                let rest = wildcard_regex(&fold_path_value(&text, case_sensitive), true)?;
                Ok(PathValue {
                    variable,
                    rest,
                    names_stream,
                })
            })?),
            Operator::Equals | Operator::StartsWith => Values::PathLiteral(each(values, |v| {
                let (variable, text, names_stream) = path_value(v, false)?;
                Ok(PathValue {
                    variable,
                    rest: fold_path_value(&text, case_sensitive),
                    names_stream,
                })
            })?),
            // `ends_with` and `contains` test the text: the value is only
            // folded, with `/` read as `\`. They do not expand path
            // variables, so a value that names one is a mistake.
            _ => Values::Text(each(values, |v| {
                if let Some(name) = known_variable_anywhere(v) {
                    return Err(CompileErrorKind::InvalidValue(format!(
                        "`%{name}%` is only expanded by `equals`, `starts_with` and `wildcard`"
                    )));
                }
                Ok(fold_path_value(&v.replace('/', "\\"), case_sensitive))
            })?),
        },
        FieldClass::FileName
        | FieldClass::Text
        | FieldClass::PrincipalName
        | FieldClass::ProbeValue
        | FieldClass::Presence => {
            let check = |v: &str| {
                if field == Field::PathExtension && v.starts_with('.') {
                    return Err(invalid("write the extension without its leading `.`"));
                }
                if matches!(field, Field::PathFileName | Field::PathExtension)
                    && v.contains(['\\', '/'])
                {
                    return Err(invalid("a file name cannot contain `\\` or `/`"));
                }
                Ok(if is_path_name(field) {
                    fold_path_value(v, case_sensitive)
                } else {
                    fold(v, case_sensitive)
                })
            };
            match operator {
                Operator::Wildcard => {
                    Values::Wildcard(each(values, |v| wildcard_regex(&check(v)?, false))?)
                }
                _ => Values::Text(each(values, check)?),
            }
        }
    })
}

/// Splits a value on `path.full` or `path.directory` into its variable and
/// the normalised rest, and reports whether it names a stream.
///
/// Without a variable, a literal must be a drive or UNC path; a wildcard
/// may be anything, such as `**\cmd.exe`. After a variable, the rest must
/// be empty or start with `\`, and must not contain `.` or `..` components,
/// which could climb out of the variable's directory.
fn path_value(
    v: &str,
    wildcard: bool,
) -> Result<(Option<PathVariable>, String, bool), CompileErrorKind> {
    let invalid = |why: String| CompileErrorKind::InvalidValue(why);
    let after_leading = variable_syntax(v).map_or(v, |(_, rest)| rest);
    if let Some(name) = known_variable_anywhere(after_leading) {
        return Err(invalid(format!(
            "`%{name}%` is only expanded at the start of a value"
        )));
    }
    let Some((name, rest)) = variable_syntax(v) else {
        // A wildcard drive (`?:\`, `*:\`) is read as a drive, under a
        // stand-in letter, so its `:` is not taken for a stream.
        let b = v.as_bytes();
        if wildcard
            && b.len() >= 2
            && matches!(b[0], b'?' | b'*')
            && b[1] == b':'
            && matches!(b.get(2), Some(b'\\' | b'/'))
        {
            let path = normalize(&format!("Q:\\{}", &v[2..]));
            let text = format!("{}{}", char::from(b[0]), &path.as_str()[1..]);
            return Ok((None, text, path.stream().is_some()));
        }
        let path = normalize(v);
        if !wildcard && !path.is_resolved() {
            return Err(invalid(
                "expected a full drive or UNC path, such as `C:\\Tools` or `\\\\server\\share`, or a path variable such as `%PROGRAMFILES%`".to_owned(),
            ));
        }
        let names_stream = path.stream().is_some();
        return Ok((None, path.as_str().to_owned(), names_stream));
    };
    let Some(variable) = PathVariable::from_name(name) else {
        return Err(invalid(format!("`%{name}%` is not a known path variable")));
    };
    let body = rest.trim_start_matches(['\\', '/']);
    if body.len() == rest.len() && !rest.is_empty() {
        return Err(invalid(format!(
            "`%{name}%` must be followed by `\\` or end the value"
        )));
    }
    // A stream-type suffix does not hide a `.` or `..` (`..::$DATA`).
    if body
        .split(['\\', '/'])
        .map(|part| part.split(':').next().unwrap_or(part))
        .any(|part| part == "." || part == "..")
    {
        return Err(invalid(
            "a value that starts with a path variable cannot contain `.` or `..` components"
                .to_owned(),
        ));
    }
    if body.is_empty() {
        return Ok((Some(variable), String::new(), false));
    }
    // Normalise under a stand-in root, so the rest is read as path
    // components and never as a UNC or device prefix.
    let path = normalize(&format!("C:\\{body}"));
    let text = match &path.as_str()[2..] {
        "\\" => String::new(),
        rest => rest.to_owned(),
    };
    Ok((Some(variable), text, path.stream().is_some()))
}

/// Parses a version fact, recording what was noticed.
fn version_fact(fact: &str, notes: &mut Notes) -> Option<Version> {
    match Version::parse_fact(fact) {
        Some((version, suffix)) => {
            if suffix {
                notes.insert(Note::VersionSuffixStripped);
            }
            Some(version)
        }
        None => {
            notes.insert(Note::VersionUnparseable);
            None
        }
    }
}

/// NFC-normalises `s`, then folds it with the simple upper-case mapping
/// unless `case_sensitive`.
#[must_use]
pub fn fold(s: &str, case_sensitive: bool) -> String {
    if case_sensitive {
        s.nfc().collect()
    } else {
        s.nfc().map(simple_upper).collect()
    }
}

/// Whether `field` tests a name in the object's path, which is compared as
/// the volume compares names ([`fold_path`], #399): `path.full`,
/// `path.directory`, `path.file_name`, `path.extension` and `path.share`.
#[must_use]
pub const fn is_path_name(field: Field) -> bool {
    matches!(field.class(), FieldClass::Path | FieldClass::FileName)
        || matches!(field, Field::PathShare)
}

/// Folds a path fact, or a name in one, as NTFS compares names (#399, #397):
/// unless `case_sensitive`, each character is upper-cased with the canonical
/// [`palisade_core::upcase::fold_with_table`] routine. There is no NFC: NTFS
/// stores names as written, so a composed and a decomposed spelling are two
/// names.
#[must_use]
pub fn fold_path(s: &str, case_sensitive: bool) -> String {
    fold_path_with_table(s, case_sensitive, None)
}

/// Folds a path fact using an explicit validated volume [`palisade_core::upcase::UpcaseTable`]
/// (or the standard Windows 7+ table when `table` is `None`) (#397).
#[must_use]
pub fn fold_path_with_table(
    s: &str,
    case_sensitive: bool,
    table: Option<&palisade_core::upcase::UpcaseTable>,
) -> String {
    if case_sensitive {
        s.to_owned()
    } else {
        palisade_core::upcase::fold_with_table(s, table)
    }
}

/// Folds a path value of a rule: NFC, the form a bundle stores text in
/// ([`crate::bundle`]), so a value means the same whether it was compiled
/// from a bundle or from the document; then [`fold_path`].
#[must_use]
pub fn fold_path_value(s: &str, case_sensitive: bool) -> String {
    let nfc: String = s.nfc().collect();
    fold_path(&nfc, case_sensitive)
}

/// The Unicode simple upper-case mapping: `c` itself when its upper case is
/// not exactly one character.
pub(crate) fn simple_upper(c: char) -> char {
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

/// Whether this path value expands the opened volume's mounted root.
pub(crate) fn uses_media_variable(value: &str) -> bool {
    variable_syntax(value).is_some_and(|(name, _)| {
        name.eq_ignore_ascii_case("hot") || name.eq_ignore_ascii_case("removable")
    })
}

/// The first known path variable written anywhere in `value`, such as
/// `TEMP` in `\\%TEMP%\\`.
fn known_variable_anywhere(value: &str) -> Option<&str> {
    value.match_indices('%').find_map(|(i, _)| {
        let (name, _) = variable_syntax(&value[i..])?;
        PathVariable::from_name(name).map(|_| name)
    })
}

/// `%NAME%` at the start of `value`, where `NAME` is ASCII letters, digits
/// and `_`: the name and the rest of the value.
fn variable_syntax(value: &str) -> Option<(&str, &str)> {
    let body = value.strip_prefix('%')?;
    let end = body.find('%')?;
    let name = &body[..end];
    let valid = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    valid.then(|| (name, &body[end + 1..]))
}

/// A whole number in decimal, with no sign and at most 20 digits.
/// A fact that is not what its field holds: unknown, never a match.
fn malformed(notes: &mut Notes) -> Tri {
    notes.insert(Note::FactMalformed);
    Tri::Unknown
}

/// A GUID in canonical form: upper case, braced, as
/// `{12345678-9ABC-DEF0-1234-56789ABCDEF0}`. Accepts either case, with or
/// without the braces. `None` if it is not one.
pub(crate) fn canonical_guid(s: &str) -> Option<String> {
    let bare = s
        .strip_prefix('{')
        .and_then(|b| b.strip_suffix('}'))
        .unwrap_or(s);
    let b = bare.as_bytes();
    let ok = b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
    ok.then(|| format!("{{{}}}", bare.to_ascii_uppercase()))
}

fn number(s: &str) -> Option<u64> {
    (!s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

/// The components of a distinguished name, such as `OU=Finance,DC=corp`,
/// from the leaf: each `TYPE=value` with the type upper-cased and the value
/// decoded, trimmed and folded. The escapes of RFC 4514 are decoded, so
/// `\,` and `\2C` are the same comma, kept inside its component. `None` if
/// a component has no `=`, an empty type or value, or an escape that RFC
/// 4514 does not define (`\q`, a lone `\` or hex digits that are not
/// UTF-8): such a name cannot be compared, so a fact is unknown and a rule
/// value is invalid.
fn dn_components(s: &str) -> Option<Vec<String>> {
    /// One component being read: its type once `=` was seen, and its
    /// characters, each with whether it was escaped (escaped spaces are
    /// not trimmed).
    #[derive(Default)]
    struct Part {
        kind: Option<String>,
        chars: Vec<(char, bool)>,
        bytes: Vec<u8>,
    }
    impl Part {
        /// Moves pending hex-escaped bytes into `chars`; `None` if they
        /// are not UTF-8.
        fn flush(&mut self) -> Option<()> {
            if !self.bytes.is_empty() {
                let text = String::from_utf8(core::mem::take(&mut self.bytes)).ok()?;
                self.chars.extend(text.chars().map(|c| (c, true)));
            }
            Some(())
        }
        fn finish(mut self, out: &mut Vec<String>) -> Option<()> {
            self.flush()?;
            let kind = self.kind?;
            let kind = kind.trim();
            let start = self
                .chars
                .iter()
                .position(|&(c, e)| e || !c.is_whitespace())?;
            let end = self
                .chars
                .iter()
                .rposition(|&(c, e)| e || !c.is_whitespace())?;
            let value: String = self.chars[start..=end].iter().map(|&(c, _)| c).collect();
            if kind.is_empty() || !kind.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return None;
            }
            out.push(format!(
                "{}={}",
                kind.to_ascii_uppercase(),
                fold(&value, false)
            ));
            Some(())
        }
    }
    let mut out = Vec::new();
    let mut part = Part::default();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let next = chars.next()?;
                if next.is_ascii_hexdigit() {
                    let low = chars.next().filter(char::is_ascii_hexdigit)?;
                    let hex = [next, low].iter().collect::<String>();
                    part.bytes.push(u8::from_str_radix(&hex, 16).ok()?);
                } else if matches!(
                    next,
                    ' ' | '"' | '#' | '+' | ',' | ';' | '<' | '=' | '>' | '\\'
                ) {
                    part.flush()?;
                    part.chars.push((next, true));
                } else {
                    return None;
                }
                // An escape inside the type is not a valid type.
                part.kind.as_ref()?;
            }
            ',' => {
                core::mem::take(&mut part).finish(&mut out)?;
            }
            '=' if part.kind.is_none() => {
                part.flush()?;
                part.kind = Some(part.chars.drain(..).map(|(c, _)| c).collect());
            }
            _ => {
                part.flush()?;
                part.chars.push((c, false));
            }
        }
    }
    part.finish(&mut out)?;
    Some(out)
}

/// The canonical form of a hash value: without a `0x` prefix, in lowercase.
/// `None` if the rest is not hexadecimal.
#[must_use]
pub fn normalize_hex(value: &str) -> Option<String> {
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| digits.to_ascii_lowercase())
}

/// The engine configuration: a linear-time engine (a lazy DFA backed by
/// a PikeVM, never a backtracker), with the size limits of #32.
fn engine() -> regex_automata::meta::Builder {
    let mut b = Regex::builder();
    b.configure(
        Regex::config()
            .nfa_size_limit(Some(REGEX_SIZE_LIMIT))
            .hybrid_cache_capacity(REGEX_SIZE_LIMIT)
            // Off explicitly, so a dependency that enables the bounded
            // backtracker through feature unification cannot turn it on.
            .backtrack(false),
    );
    b
}

fn build_error(e: &regex_automata::meta::BuildError) -> CompileErrorKind {
    if e.size_limit().is_some() {
        CompileErrorKind::PatternTooLarge
    } else {
        CompileErrorKind::RegexSyntax(e.to_string())
    }
}

/// Compiles a user's regular expression, anchored at both ends unless
/// `anchored` is false.
fn compile_regex(
    pattern: &str,
    case_sensitive: bool,
    anchored: bool,
) -> Result<Regex, CompileErrorKind> {
    use regex_syntax::ast::ErrorKind;
    use regex_syntax::hir::{Hir, Look};

    // Parse first, and reject anything that does not parse on its own. The
    // anchors are added to the parsed tree, and the engine is built from
    // that tree, so no pattern text is ever joined to other text: no
    // pattern can escape the anchors (`a)|(?:b` is a syntax error), and
    // nothing is printed and parsed again.
    let hir = regex_syntax::ParserBuilder::new()
        .case_insensitive(!case_sensitive)
        .build()
        .parse(pattern)
        .map_err(|e| match &e {
            regex_syntax::Error::Parse(ast) => match ast.kind() {
                ErrorKind::UnsupportedLookAround => CompileErrorKind::RegexLookAround,
                ErrorKind::UnsupportedBackreference => CompileErrorKind::RegexBackreference,
                _ => CompileErrorKind::RegexSyntax(e.to_string()),
            },
            _ => CompileErrorKind::RegexSyntax(e.to_string()),
        })?;
    let tree = if anchored {
        Hir::concat(vec![Hir::look(Look::Start), hir, Hir::look(Look::End)])
    } else {
        hir
    };
    engine().build_from_hir(&tree).map_err(|e| build_error(&e))
}

/// One piece of a wildcard pattern.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Token {
    Literal(char),
    Separator,
    Star,
    DoubleStar,
    One,
}

fn tokens(pattern: &str, path: bool) -> Vec<Token> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '[' if matches!(chars.get(i + 1), Some('*' | '?'))
                && chars.get(i + 2) == Some(&']') =>
            {
                out.push(Token::Literal(chars[i + 1]));
                i += 3;
            }
            '*' => {
                let run = chars[i..].iter().take_while(|c| **c == '*').count();
                out.push(if run > 1 {
                    Token::DoubleStar
                } else {
                    Token::Star
                });
                i += run;
            }
            '?' => {
                out.push(Token::One);
                i += 1;
            }
            '\\' if path => {
                out.push(Token::Separator);
                i += 1;
            }
            c => {
                out.push(Token::Literal(c));
                i += 1;
            }
        }
    }
    out
}

/// Compiles a folded wildcard pattern to an anchored regular expression.
fn wildcard_regex(pattern: &str, path: bool) -> Result<Regex, CompileErrorKind> {
    let mut toks = tokens(pattern, path);
    if path {
        // `**\**` is the same as `**`: drop a whole-component `**` that
        // directly follows another.
        let mut i = 0;
        while i + 2 < toks.len() {
            let whole_first =
                toks[i] == Token::DoubleStar && (i == 0 || toks[i - 1] == Token::Separator);
            let whole_second = toks[i + 2] == Token::DoubleStar
                && matches!(toks.get(i + 3), None | Some(Token::Separator));
            if whole_first && toks[i + 1] == Token::Separator && whole_second {
                toks.drain(i + 1..i + 3);
            } else {
                i += 1;
            }
        }
    }
    let mut re = String::from(r"(?s)\A");
    let mut i = 0;
    while i < toks.len() {
        let next = toks.get(i + 1).copied();
        let after = toks.get(i + 2).copied();
        match toks[i] {
            // `\**\`: zero or more whole components.
            Token::Separator
                if path && next == Some(Token::DoubleStar) && after == Some(Token::Separator) =>
            {
                re.push_str(r"\\(?:.*\\)?");
                i += 3;
            }
            // A trailing `\**`: the directory itself or anything below it.
            Token::Separator if path && next == Some(Token::DoubleStar) && after.is_none() => {
                re.push_str(r"(?:\\.*)?");
                i += 2;
            }
            // A leading `**\`: any number of leading components.
            Token::DoubleStar if path && i == 0 && next == Some(Token::Separator) => {
                re.push_str(r"(?:.*\\)?");
                i += 2;
            }
            tok => {
                match tok {
                    Token::Separator => re.push_str(r"\\"),
                    // A `*` that is a whole component matches a component,
                    // which is never empty: `C:\*` does not match `C:\`.
                    Token::Star
                        if path
                            && (i == 0 || toks[i - 1] == Token::Separator)
                            && matches!(next, None | Some(Token::Separator)) =>
                    {
                        re.push_str(r"[^\\]+");
                    }
                    Token::Star if path => re.push_str(r"[^\\]*"),
                    Token::One if path => re.push_str(r"[^\\]"),
                    Token::Star | Token::DoubleStar => re.push_str(".*"),
                    Token::One => re.push('.'),
                    Token::Literal(c) => {
                        let mut buf = [0u8; 4];
                        re.push_str(&regex_syntax::escape(c.encode_utf8(&mut buf)));
                    }
                }
                i += 1;
            }
        }
    }
    re.push_str(r"\z");
    // The text is generated here, with every literal escaped.
    engine().build(&re).map_err(|e| build_error(&e))
}

pub(crate) mod anchor;
pub(crate) mod scratch;

use scratch::{with_folded, with_nfc, with_path_folded};

#[cfg(test)]
mod tests;
