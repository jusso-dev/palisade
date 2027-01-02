//! Match trees, identity/context fields, and operators (#30, #31, #32, #33).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[doc = "A condition tree (#33).\n\nEach node is an object with exactly one key: `all`, `any`, `not`,\n`criterion` or `ref`."]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Match {
    #[doc = "Matches when every child matches. Needs at least one child, except\nas the whole match of a `catch_all` rule, where an empty `all`\nmatches every object (#329)."]
    All(#[schemars(length(min = 1))] Vec<Match>),
    /// Matches when any child matches. Needs at least one child.
    Any(#[schemars(length(min = 1))] Vec<Match>),
    /// Matches when the child does not.
    Not(Box<Match>),
    /// One test of one fact.
    Criterion(Criterion),
    #[doc = "A reference to a reusable match fragment or application definition\nin a library (#37), by ID and an optional version pin. A policy\ndocument that is evaluated never holds one: the hierarchy replaces\nevery reference with the tree it names when it builds the effective\npolicy, and validation rejects one that is left (`unresolved_ref`)."]
    Ref(crate::library::LibraryRef),
}

impl Match {
    /// Iterative nesting depth (a single criterion has depth 1).
    #[must_use]
    pub fn depth(&self) -> usize {
        let (mut deepest, mut stack) = (0, vec![(self, 1usize)]);
        while let Some((node, depth)) = stack.pop() {
            deepest = deepest.max(depth);
            for child in node.children() {
                stack.push((child, depth.saturating_add(1)));
            }
        }
        deepest
    }

    /// The direct children of this node.
    #[must_use]
    pub fn children(&self) -> &[Match] {
        match self {
            Self::All(children) | Self::Any(children) => children,
            Self::Not(child) => core::slice::from_ref(child),
            Self::Criterion(_) | Self::Ref(_) => &[],
        }
    }
}

impl Drop for Match {
    fn drop(&mut self) {
        let mut stack = Vec::new();
        take_children(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            take_children(&mut node, &mut stack);
        }
    }
}

fn take_children(node: &mut Match, stack: &mut Vec<Match>) {
    match node {
        Match::All(children) | Match::Any(children) => stack.append(children),
        Match::Not(child) => stack.push(core::mem::replace(child.as_mut(), Match::All(Vec::new()))),
        Match::Criterion(_) | Match::Ref(_) => {}
    }
}

#[doc = "A test of one fact about the object or its context: `field operator\nvalues`.\n\nValues are combined with OR for positive operators and with AND for\nnegative ones (#32): `not_contains [a, b]` means neither `a` nor `b`."]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = values_by_operator)]
pub struct Criterion {
    /// The fact being tested.
    pub field: Field,
    /// How it is compared.
    pub operator: Operator,
    #[doc = "1 to 25 values. Each is at most 2048 bytes of UTF-8; the schema can\nonly bound the length in characters, so validation checks the bytes.\n`is_true` and `is_false` take no values, and the key may be left out."]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 25), inner(length(min = 1, max = 2048)))]
    pub values: Vec<String>,
    #[doc = "Compare strings case-sensitively. Unset means the field's default\n(#32), which is case-insensitive for every field defined so far.\nOnly text, paths, file names, account names and tags have a case;\nother fields (hashes, versions, SIDs, group sets, yes-or-no facts and\nsession types) reject this option."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_sensitive: Option<bool>,
    #[doc = "Only for `regex` and `not_regex`: `false` lets the pattern match\nanywhere in the fact instead of the whole fact (#32). Unset means\n`true`."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchored: Option<bool>,
    #[doc = "Only for positive tests of `path.full`: `true` lets a value that\nnames no alternate data stream also match a stream of a file it\nmatches, so `C:\\\\Tools\\\\*` matches `C:\\\\Tools\\\\a.exe:s` (#32).\nUnset means `false`: a stream is its own object."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_ads: Option<bool>,
    #[doc = "Only for `user.ou` and `device.ou`: `true` also matches objects in\nevery organisational unit below the named one (#33). Unset means\n`false`: the object must be directly in it."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_sub_ous: Option<bool>,
    #[doc = "Only in a mandatory blocklist: when the fact is unknown, this\ncriterion counts towards the deny applying (`match`, or `no_match`\nunder an odd number of `not` nodes), so the shipped blocklists fail\nclosed (#32, #87). Unset means `false`."]
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub safety_critical: bool,
    #[doc = "Only for `signer.*` fields: which signatures take part, and what\neach must also satisfy (#31). The options bind to the signature the\nfield is read from, so `min_key_bits` on a publisher test needs the\npublisher's own signature to have the key size. Unset means every\noption's default."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<Box<SignerOptions>>,
    #[doc = "Only for `env.*`, `reg.*` and `fs.*` fields, which need it: what the\ncriterion probes (#329). An environment variable's name; a registry\nkey, starting with its hive (`HKLM`, `HKCU`, `HKU` or `HKCR`, or\nthe long names); or a drive or UNC path, with no wildcard or stream."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 2048))]
    pub target: Option<String>,
    #[doc = "Only for `reg.value`: the name of the value. Unset means the key's\ndefault value."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 2048))]
    pub value_name: Option<String>,
    #[doc = "Only for `process.argv`: the argument tested, from the start (0 is\nthe program name) or, when negative, from the end (-1 is the last).\nUnset means any argument after the program name."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = -255, max = 255))]
    pub arg_index: Option<i16>,
    #[doc = "When the agent refreshes what this criterion probes (#33, #329).\nRequired on a `cold` field (`fs.*`), allowed on a `warm` one\n(`env.*`, `reg.*`), and not applicable to a `hot` one. Unset on a\nwarm field means every decision."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluate: Option<Cadence>,
    #[doc = "Only for `member_of` and `not_member_of` on a SHA-256 hash field\n(`hash.sha256`, `hash.authenticode_sha256`, `hash.page_sha256`,\n`hash.msi_fuzzy_sha256`): the library hash set the fact is tested\nagainst (#368), by ID and pinned version, instead of `values`. The\nhierarchy pins `latest` to the version it resolves; a bundle carries\nthe set itself. A set the evaluator does not have at that version,\nfor that field, is unknown, so it never lets an allow match."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<crate::library::LibraryRef>,
}

/// How costly a field's fact is to collect at decision time (#33, #329).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CostClass {
    /// Already in memory when a decision starts.
    Hot,
    /// A cached lookup (environment block or registry).
    Warm,
    /// A lookup that may wait on disk or network (file system).
    Cold,
}

#[doc = "When the agent refreshes a probed fact (#33, #329). The result is cached\nin the context until then."]
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Cadence {
    /// Once in each logon session.
    OncePerSession,
    /// Once after each boot.
    OncePerBoot,
    /// Each time a new policy is applied.
    OnPolicyChange,
}

impl Criterion {
    /// Builds a criterion with every optional field unset.
    #[must_use]
    pub fn new<S: Into<String>>(
        field: Field,
        operator: Operator,
        values: impl IntoIterator<Item = S>,
    ) -> Self {
        Self {
            field,
            operator,
            values: values.into_iter().map(Into::into).collect(),
            case_sensitive: None,
            anchored: None,
            match_ads: None,
            include_sub_ous: None,
            safety_critical: false,
            signer: None,
            target: None,
            value_name: None,
            arg_index: None,
            evaluate: None,
            set: None,
        }
    }

    /// Tests `field` against the library hash set `set` (#368).
    #[must_use]
    pub fn in_hash_set(field: Field, set: crate::library::LibraryRef, negated: bool) -> Self {
        let op = if negated {
            Operator::NotMemberOf
        } else {
            Operator::MemberOf
        };
        Self {
            set: Some(set),
            ..Self::new(field, op, Vec::<String>::new())
        }
    }

    /// Whether this criterion tests a library hash set (#368).
    #[must_use]
    pub const fn is_set_test(&self) -> bool {
        self.set.is_some()
    }

    /// Minimum and maximum number of values this criterion takes.
    #[must_use]
    pub const fn value_count(&self) -> (usize, usize) {
        if self.set.is_some() {
            (0, 0)
        } else {
            self.operator.value_count()
        }
    }

    /// Whether the operator is valid for `self.field` (including hash-set tests).
    #[must_use]
    pub const fn operator_fits(&self) -> bool {
        if self.set.is_some() {
            crate::hashset::field_allowed(self.field)
                && matches!(self.operator, Operator::MemberOf | Operator::NotMemberOf)
        } else {
            self.operator.applies_to_field(self.field)
        }
    }

    /// Builds a probe criterion for `env.*`, `reg.*`, or `fs.*` (#329).
    #[must_use]
    pub fn probe<S: Into<String>>(
        field: Field,
        operator: Operator,
        target: impl Into<String>,
        values: impl IntoIterator<Item = S>,
    ) -> Self {
        Self {
            target: Some(target.into()),
            ..Self::new(field, operator, values)
        }
    }
}

#[doc = "The options of a signer criterion (#31).\n\nA signer criterion matches if any signature that takes part satisfies\nit. A signature takes part when its status is accepted, it comes from\nthe chosen source and has the chosen index, and it meets every\nconstraint here (`signed_after`, `countersigned`, `min_key_bits` and\n`disallowed_algorithms`). A constraint whose fact is unknown makes that\nsignature's result unknown, never a match."]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignerOptions {
    #[doc = "Only for `signer.publisher`: the part of the leaf subject compared.\nUnset means `cn`."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<SubjectComponent>,
    #[doc = "Only for `signer.tbs_hash` and `signer.spki_sha256`: where in the\nchain the certificate must be. Unset means `any`."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<TbsPosition>,
    #[doc = "The signature statuses that can match. Unset means `valid`,\n`valid_expired_timestamped` and `catalog_signed`. `digest_mismatch`\ncannot be listed: see `allow_digest_mismatch`. Validation warns when\na rule that lets an object run accepts any other status."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 6))]
    pub accept_status: Option<Vec<crate::facts::SignerStatus>>,
    #[doc = "Let a signature whose signed digest does not match the file take\npart: the file was changed after it was signed. Validation always\nwarns about it. Unset means `false`."]
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub allow_digest_mismatch: bool,
    /// Where the signature must come from. Unset means `any`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SignerSource>,
    #[doc = "Only the signature at this index, counted from 0 among the\nsignatures of `source`: 0 is the primary embedded signature, 1 the\nfirst nested one. Unset means any signature."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(max = MAX_SIGNATURE_INDEX))]
    pub signature_index: Option<u8>,
    #[doc = "A trusted timestamp must show that the signature was made at or\nafter this instant: an RFC 3339 time with an offset, such as\n`2024-01-01T00:00:00Z`. A signature with no trusted timestamp is\nunknown."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 64))]
    pub signed_after: Option<String>,
    #[doc = "The signature must carry an RFC 3161 timestamp that verifies.\nUnset means `false`: no requirement."]
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub countersigned: bool,
    #[doc = "Every key in the signature's chain must be at least this strong, in\nRSA-equivalent bits (see [`crate::facts::KeyFact::rsa_equivalent_bits`])."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = MAX_KEY_BITS))]
    pub min_key_bits: Option<u32>,
    #[doc = "The signature must use none of these digest algorithms, in the\nfile digest, the signer information or any certificate of its chain."]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 6))]
    pub disallowed_algorithms: Vec<crate::facts::DigestAlgorithm>,
}

/// The largest `signature_index`.
pub const MAX_SIGNATURE_INDEX: u8 = 63;
/// The largest `min_key_bits`.
pub const MAX_KEY_BITS: u32 = 16_384;

#[doc = "The part of the leaf certificate's subject that `signer.publisher`\ncompares (#31)."]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SubjectComponent {
    /// The common name.
    #[default]
    Cn,
    /// The organisation.
    O,
    /// The whole distinguished name, as RFC 4514 writes it.
    FullDn,
}

#[doc = "Where the certificate of a `signer.tbs_hash` or `signer.spki_sha256`\ntest must be (#31, #318)."]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TbsPosition {
    /// The leaf: the certificate that signed.
    Leaf,
    /// Any certificate between the leaf and the root.
    Intermediate,
    /// The root of the chain.
    Root,
    /// Anywhere in the chain.
    #[default]
    Any,
}

/// Where the signatures a signer criterion looks at come from (#31).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignerSource {
    /// Embedded in the file.
    Embedded,
    /// A signed catalog that lists the file's hash.
    Catalog,
    /// Either.
    #[default]
    Any,
}

/// The type of a field's value, deciding accepted operators and comparison rules (#32).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldClass {
    /// A hexadecimal digest of a fixed length.
    Hash {
        /// The number of hex digits.
        hex_len: usize,
    },
    /// A full path or directory (normalised, supporting path variables and `**`).
    Path,
    /// One path component, such as a file name or extension.
    FileName,
    /// Free text, such as a signer name.
    Text,
    /// A dotted version number.
    Version,
    /// A principal's account name without regular expressions (#32, #33).
    PrincipalName,
    /// One security identifier (`S-1-...`, #33).
    Sid,
    /// A set of principals (SIDs and cloud-directory object IDs, #33).
    PrincipalSet,
    /// A set of tags (#33).
    TagSet,
    /// A yes-or-no fact (#33).
    Bool,
    /// The type of a session (#33).
    SessionType,
    /// A whole number (#32).
    Number,
    /// An ordered token integrity level (#33).
    IntegrityLevel,
    /// A directory distinguished name (#33).
    DistinguishedName,
    /// One IP address (#32).
    Ip,
    /// A set of IP addresses (#32).
    IpSet,
    /// A set of MAC addresses (#33).
    MacSet,
    /// A set of DNS suffixes or names (#33).
    NameSet,
    /// A day of the week (#32).
    Weekday,
    /// A time of day (#32).
    TimeOfDay,
    /// A calendar date (#32).
    Date,
    /// A hexadecimal digest of 40, 64, 96, or 128 digits (#31).
    Digest,
    /// A set of dotted object identifiers (#31).
    OidSet,
    /// A GUID compared with or without braces (#328).
    Guid,
    /// Presence of a probed `target` (`exists`/`not_exists`, #329).
    Presence,
    /// Value of a probed `target` (presence, text, or ordered number, #329).
    ProbeValue,
}

impl FieldClass {
    /// Whether text of this class has a case, so `case_sensitive` applies.
    #[must_use]
    pub const fn has_case(self) -> bool {
        matches!(
            self,
            Self::Path
                | Self::FileName
                | Self::Text
                | Self::PrincipalName
                | Self::TagSet
                | Self::NameSet
                | Self::ProbeValue
        )
    }
}

/// How firmly a criterion identifies an object (#31), ordered weakest to strongest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Strength {
    /// Weak attributes (names, version strings, page hash, or CA-level signer properties).
    Weak,
    /// Trust-backed identities (publisher or path).
    Medium,
    /// Collision-resistant hashes of content or signing certificate/key.
    Strong,
}

macro_rules! define_fields {
    (@class Hash($n:literal)) => { FieldClass::Hash { hex_len: $n } };
    (@class $c:ident) => { FieldClass::$c };
    (@strength S) => { Some(Strength::Strong) };
    (@strength M) => { Some(Strength::Medium) };
    (@strength W) => { Some(Strength::Weak) };
    (@strength _) => { None };
    (@family _) => { None };
    (@family $f:ident) => { Some(super::CaseSensitivityFamily::$f) };
    ($(($var:ident, $name:literal, $class:ident $(($cl_arg:literal))?, $str:tt, $fam:tt, $doc:literal)),* $(,)?) => {
        #[doc = "The identity facts a criterion can test (#31).\n\nThis is the part of the #31 catalogue that has a matcher: hashes, the\nsigner and its certificates, the path and the version resource. The\nother families (packaged apps, installers, ownership, origin and process\nrelationships) arrive in later minor versions, each with its facts and\nmatcher."]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
        pub enum Field { $(#[doc = $doc] #[serde(rename = $name)] $var,)* }

        impl Field {
            /// Every field, in declaration order.
            pub const ALL: [Self; 128] = [$(Self::$var,)*];
            /// The field family for [`super::PolicySettings::case_sensitivity_defaults`] (#328).
            #[must_use]
            pub const fn case_family(self) -> Option<super::CaseSensitivityFamily> {
                match self { $(Self::$var => define_fields!(@family $fam),)* }
            }
            /// The type of this field's value.
            #[must_use]
            pub const fn class(self) -> FieldClass {
                match self { $(Self::$var => define_fields!(@class $class $(($cl_arg))?),)* }
            }
            /// Canonical dotted wire name of this field (matching its serde rename).
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$var => $name,)* }
            }
            /// How firmly a positive test identifies an object (`None` for context fields, #31).
            #[must_use]
            pub const fn strength(self) -> Option<Strength> {
                match self { $(Self::$var => define_fields!(@strength $str),)* }
            }
        }
    };
}

define_fields!(
    (
        HashSha256,
        "hash.sha256",
        Hash(64),
        S,
        _,
        "SHA-256 of the whole file. The primary identity (ADR 0008)."
    ),
    (
        HashSha384,
        "hash.sha384",
        Hash(96),
        S,
        _,
        "SHA-384 of the whole file."
    ),
    (
        HashSha512,
        "hash.sha512",
        Hash(128),
        S,
        _,
        "SHA-512 of the whole file."
    ),
    (
        HashAuthenticodeSha256,
        "hash.authenticode_sha256",
        Hash(64),
        S,
        _,
        "SHA-256 Authenticode image hash: the PE image without its checksum,\nsecurity directory entry and certificate table."
    ),
    (
        HashAuthenticodeSha1,
        "hash.authenticode_sha1",
        Hash(40),
        W,
        _,
        "SHA-1 Authenticode image hash. Compatibility only (ADR 0008)."
    ),
    (
        HashPageSha256,
        "hash.page_sha256",
        Hash(64),
        W,
        _,
        "SHA-256 hash of the first page of the image, for OS-native policy\nformats. It covers only that page, so it is a weak identity alone."
    ),
    (
        HashPageSha1,
        "hash.page_sha1",
        Hash(40),
        W,
        _,
        "SHA-1 hash of the first page of the image. Compatibility only\n(ADR 0008)."
    ),
    (
        HashMsiFuzzySha256,
        "hash.msi_fuzzy_sha256",
        Hash(64),
        S,
        _,
        "SHA-256 of an installer package with its timestamps left out, so\nrebuilds of the same content share one value (#3)."
    ),
    (
        HashSha1,
        "hash.sha1",
        Hash(40),
        W,
        _,
        "SHA-1 of the whole file. Compatibility only (ADR 0008)."
    ),
    (
        HashMd5,
        "hash.md5",
        Hash(32),
        W,
        _,
        "MD5 of the whole file. Compatibility only (ADR 0008)."
    ),
    (
        SignerPublisher,
        "signer.publisher",
        Text,
        M,
        Signer,
        "The leaf signer's subject common name."
    ),
    (
        SignerIssuer,
        "signer.issuer",
        Text,
        W,
        Signer,
        "The common name of the leaf certificate's issuer."
    ),
    (
        SignerLeafThumbprint,
        "signer.leaf_thumbprint",
        Hash(64),
        S,
        _,
        "The SHA-256 thumbprint of the leaf certificate."
    ),
    (
        PathFull,
        "path.full",
        Path,
        M,
        Path,
        "The normalised full path."
    ),
    (
        PathRequested,
        "path.requested",
        Path,
        W,
        Path,
        "The caller's pre-resolution requested path prior to symlink, junction\nor reparse resolution (#559). Fails closed (unknown) when absent and\nnever falls back to `path.full`."
    ),
    (
        PathDirectory,
        "path.directory",
        Path,
        M,
        Path,
        "The parent directory."
    ),
    (
        PathFileName,
        "path.file_name",
        FileName,
        W,
        Path,
        "The on-disk file name."
    ),
    (
        PathExtension,
        "path.extension",
        FileName,
        W,
        Path,
        "The file extension, without its leading dot."
    ),
    (
        MetaOriginalFilename,
        "meta.original_filename",
        Text,
        W,
        Meta,
        "The original file name from the version resource."
    ),
    (
        MetaInternalName,
        "meta.internal_name",
        Text,
        W,
        Meta,
        "The internal name from the version resource."
    ),
    (
        MetaFileDescription,
        "meta.file_description",
        Text,
        W,
        Meta,
        "The file description from the version resource."
    ),
    (
        MetaProductName,
        "meta.product_name",
        Text,
        W,
        Meta,
        "The product name from the version resource."
    ),
    (
        MetaCompanyName,
        "meta.company_name",
        Text,
        W,
        Meta,
        "The company name from the version resource."
    ),
    (
        MetaFileVersion,
        "meta.file_version",
        Version,
        W,
        _,
        "The file version from the version resource."
    ),
    (
        MetaProductVersion,
        "meta.product_version",
        Version,
        W,
        _,
        "The product version from the version resource."
    ),
    (
        UserSid,
        "user.sid",
        Sid,
        _,
        _,
        "Context (#33): the SID of the user the process runs as."
    ),
    (
        UserName,
        "user.name",
        PrincipalName,
        _,
        User,
        "Context (#33): the user's account name, as `DOMAIN\\user` or as a\nuser principal name (`user@example.org`). Either form can match.\nRegular expressions are not allowed: match principals by SID where\nyou can (#32)."
    ),
    (
        UserGroups,
        "user.groups",
        PrincipalSet,
        _,
        _,
        "Context (#33): the groups in the user's token, as SIDs, and the\nuser's cloud-directory groups, as object IDs."
    ),
    (
        UserPrimaryGroup,
        "user.primary_group",
        Sid,
        _,
        _,
        "Context (#33): the SID of the user's primary group."
    ),
    (
        UserIsAdmin,
        "user.is_admin",
        Bool,
        _,
        _,
        "Context (#33): the token holds the local Administrators group,\nenabled or filtered by UAC."
    ),
    (
        UserIsElevated,
        "user.is_elevated",
        Bool,
        _,
        _,
        "Context (#33): the token is elevated."
    ),
    (
        UserIsServiceAccount,
        "user.is_service_account",
        Bool,
        _,
        _,
        "Context (#33): the user is a service account."
    ),
    (
        UserIsSystem,
        "user.is_system",
        Bool,
        _,
        _,
        "Context (#33): the user is the local system account."
    ),
    (
        DeviceHostname,
        "device.hostname",
        Text,
        _,
        Device,
        "Context (#33): the device's host name."
    ),
    (
        DeviceFqdn,
        "device.fqdn",
        Text,
        _,
        Device,
        "Context (#33): the device's fully qualified domain name."
    ),
    (
        DeviceDomain,
        "device.domain",
        Text,
        _,
        Device,
        "Context (#33): the DNS name of the device's domain."
    ),
    (
        DeviceNetbios,
        "device.netbios",
        Text,
        _,
        Device,
        "Context (#33): the device's NetBIOS name."
    ),
    (
        DeviceAdSite,
        "device.ad_site",
        Text,
        _,
        Device,
        "Context (#33): the directory site the device is in."
    ),
    (
        DeviceGroups,
        "device.groups",
        PrincipalSet,
        _,
        _,
        "Context (#33): the device's computer groups, as SIDs, and its\ncloud-directory device groups, as object IDs."
    ),
    (
        DeviceTags,
        "device.tags",
        TagSet,
        _,
        Device,
        "Context (#33): the Palisade tags assigned to the device."
    ),
    (
        DeviceOsVersion,
        "device.os_version",
        Version,
        _,
        _,
        "Context (#33): the operating system version."
    ),
    (
        DeviceOsEdition,
        "device.os_edition",
        Text,
        _,
        Device,
        "Context (#33): the operating system edition."
    ),
    (
        DeviceArch,
        "device.arch",
        Text,
        _,
        Device,
        "Context (#33): the processor architecture, such as `x64` or `arm64`."
    ),
    (
        DeviceIsServer,
        "device.is_server",
        Bool,
        _,
        _,
        "Context (#33): the device runs a server edition."
    ),
    (
        DeviceIsDomainController,
        "device.is_domain_controller",
        Bool,
        _,
        _,
        "Context (#33): the device is a domain controller."
    ),
    (
        DeviceIsLaptop,
        "device.is_laptop",
        Bool,
        _,
        _,
        "Context (#33): the device is a laptop."
    ),
    (
        DeviceIsVdi,
        "device.is_vdi",
        Bool,
        _,
        _,
        "Context (#33): the device is a virtual desktop."
    ),
    (
        DeviceIsTerminalServer,
        "device.is_terminal_server",
        Bool,
        _,
        _,
        "Context (#33): the device is a multi-session terminal server."
    ),
    (
        SessionType,
        "session.type",
        SessionType,
        _,
        _,
        "Context (#33): how the session was started: `console`, `rdp`,\n`remote_shell`, `service`, `batch` or `network`."
    ),
    (
        SessionClientHostname,
        "session.client_hostname",
        Text,
        _,
        Session,
        "Context (#33): the host name of the client connected to the session,\non a multi-session host."
    ),
    (
        SessionIsRemote,
        "session.is_remote",
        Bool,
        _,
        _,
        "Context (#33): the session is remote."
    ),
    (
        UserIntegrityLevel,
        "user.integrity_level",
        IntegrityLevel,
        _,
        _,
        "Context (#33): the integrity level of the process token: `untrusted`,\n`low`, `medium`, `medium_plus`, `high`, `system` or `protected`.\nOrdered, so `ge` and `le` compare levels."
    ),
    (
        UserOu,
        "user.ou",
        DistinguishedName,
        _,
        _,
        "Context (#33): the organisational unit of the user's directory\nobject, as a distinguished name such as `OU=Finance,DC=corp,DC=example`.\nWith `include_sub_ous`, units below it match too."
    ),
    (
        DeviceOu,
        "device.ou",
        DistinguishedName,
        _,
        _,
        "Context (#33): the organisational unit of the device's directory\nobject, as for `user.ou`."
    ),
    (
        DeviceOsBuild,
        "device.os_build",
        Number,
        _,
        _,
        "Context (#33): the operating system build number, such as `22631`."
    ),
    (
        SessionId,
        "session.id",
        Number,
        _,
        _,
        "Context (#33): the session ID."
    ),
    (
        SessionClientIp,
        "session.client_ip",
        Ip,
        _,
        _,
        "Context (#33): the IP address of the client connected to the\nsession, on a multi-session host."
    ),
    (
        NetIp,
        "net.ip",
        IpSet,
        _,
        _,
        "Context (#33): every local interface address. A network test\n(`ip_in_cidr`, `ip_between`, `ip_wildcard`) matches if any address\ndoes; a set test holds the addresses as a set, so `all_of` needs\nevery listed address to be present."
    ),
    (
        NetMac,
        "net.mac",
        MacSet,
        _,
        _,
        "Context (#33): every local interface MAC address."
    ),
    (
        NetDnsSuffix,
        "net.dns_suffix",
        NameSet,
        _,
        Net,
        "Context (#33): every connection-specific DNS suffix."
    ),
    (
        NetConnectedToServer,
        "net.connected_to_server",
        Bool,
        _,
        _,
        "Context (#33): the device can reach its server now."
    ),
    (
        NetLocation,
        "net.location",
        NameSet,
        _,
        Net,
        "Context (#33, #38): the names of the network locations the device is\nin, such as `corporate`, `remote` or `offline`."
    ),
    (
        TimeWeekday,
        "time.weekday",
        Weekday,
        _,
        _,
        "Context (#33): the day of the week of the evaluation, as `mon` to\n`sun`, in the clock the policy's `time_zone_basis` names."
    ),
    (
        TimeLocalTime,
        "time.local_time",
        TimeOfDay,
        _,
        _,
        "Context (#33): the time of day of the evaluation, as `HH:MM`, in the\npolicy's clock."
    ),
    (
        TimeDate,
        "time.date",
        Date,
        _,
        _,
        "Context (#33): the date of the evaluation, as `YYYY-MM-DD`, in the\npolicy's clock."
    ),
    (
        SignerLeafThumbprintSha1,
        "signer.leaf_thumbprint_sha1",
        Hash(40),
        W,
        _,
        "The SHA-1 thumbprint of the leaf certificate. Compatibility only\n(ADR 0008)."
    ),
    (
        SignerPca,
        "signer.pca",
        Text,
        W,
        Signer,
        "The subject common name of the highest certificate below the root,\nas the signature provides it: the PCA."
    ),
    (
        SignerRootThumbprint,
        "signer.root_thumbprint",
        Hash(64),
        W,
        _,
        "The SHA-256 thumbprint of the chain's root certificate."
    ),
    (
        SignerRootThumbprintSha1,
        "signer.root_thumbprint_sha1",
        Hash(40),
        W,
        _,
        "The SHA-1 thumbprint of the chain's root certificate. Compatibility\nonly (ADR 0008)."
    ),
    (
        SignerTbsHash,
        "signer.tbs_hash",
        Digest,
        S,
        _,
        "The hash of a chain certificate's `tbsCertificate`, under the\ncertificate's own signature digest (40, 64, 96 or 128 hex digits).\nIt identifies that one certificate: the `tbsCertificate` includes\nthe serial number and the validity period (RFC 5280), so a\ncertificate reissued with the same key has another TBS hash, and\neach issue needs its own rule; `signer.spki_sha256` names the key\nacross every certificate that carries it. `signer.position` says\nwhich certificate. A 40-digit (SHA-1) value is compatibility only\n(ADR 0008)."
    ),
    (
        SignerEku,
        "signer.eku",
        OidSet,
        W,
        _,
        "The extended key usages of the leaf certificate, as dotted OIDs,\nsuch as `1.3.6.1.5.5.7.3.3` (code signing). A leaf without the\nextension has none."
    ),
    (
        SignerSpkiSha256,
        "signer.spki_sha256",
        Hash(64),
        S,
        _,
        "The SHA-256 of a chain certificate's DER `SubjectPublicKeyInfo`: its\npublic key (#318). Unlike the TBS hash it stays the same when a\ncertificate is reissued for the same key, so a deny on a stolen\nkey's hash also blocks every reissue. `signer.position` says which\ncertificate. A key above the leaf belongs to a certificate\nauthority, which vouches for everything it signs."
    ),
    (
        MetaLegalCopyright,
        "meta.legal_copyright",
        Text,
        W,
        Meta,
        "The `LegalCopyright` string from the version resource (#328)."
    ),
    (
        MetaLanguage,
        "meta.language",
        Text,
        W,
        Meta,
        "The language and code page of the version-resource block the other\n`meta.*` strings were read from, as its key is written: eight hex\ndigits, such as `040904b0` (#328)."
    ),
    (
        MetaFileNameFallback,
        "meta.file_name_fallback",
        Text,
        W,
        Meta,
        "The file's effective name (#328): the first of the original file\nname, internal name, file description and product name that the\nversion resource has, or the name on disk when it has none."
    ),
    (
        MetaFileSize,
        "meta.file_size",
        Number,
        W,
        _,
        "The file's size in bytes, as a whole number (#328)."
    ),
    (
        MetaPeMachine,
        "meta.pe_machine",
        Text,
        W,
        Meta,
        "The PE image's COFF machine, by name: `i386`, `amd64`, `arm64`,\n`arm64_ec`, `arm64_x`, `arm_nt` and so on (#328)."
    ),
    (
        MetaPeSubsystem,
        "meta.pe_subsystem",
        Text,
        W,
        Meta,
        "The PE image's subsystem, by name: `windows_gui`, `windows_cui`,\n`native`, `efi_application` and so on (#328)."
    ),
    (
        MetaIsDotnet,
        "meta.is_dotnet",
        Bool,
        W,
        _,
        "Whether the PE image is a .NET assembly: it has a CLR runtime header\n(#328)."
    ),
    (
        PackageFamilyName,
        "package.family_name",
        Text,
        W,
        Meta,
        "The signed package manifest's family name. Pair with the trusted publisher (#78)."
    ),
    (
        MsiProductCode,
        "msi.product_code",
        Guid,
        W,
        _,
        "A Windows Installer package's `ProductCode` (#328), a GUID. Compared\nas a GUID: braces and case do not matter."
    ),
    (
        MsiUpgradeCode,
        "msi.upgrade_code",
        Guid,
        W,
        _,
        "A Windows Installer package's `UpgradeCode` (#328), a GUID shared by\nevery version of a product."
    ),
    (
        MsiProductName,
        "msi.product_name",
        Text,
        W,
        Msi,
        "A Windows Installer package's `ProductName` (#328). Free text the\nauthor chooses."
    ),
    (
        MsiManufacturer,
        "msi.manufacturer",
        Text,
        W,
        Msi,
        "A Windows Installer package's `Manufacturer` (#328). Free text the\nauthor chooses: never a publisher."
    ),
    (
        MsiProductVersion,
        "msi.product_version",
        Version,
        W,
        _,
        "A Windows Installer package's `ProductVersion` (#328)."
    ),
    (
        MsiPackageCode,
        "msi.package_code",
        Guid,
        W,
        _,
        "A Windows Installer package's `PackageCode` (#328): the GUID of one\nbuild of the package."
    ),
    (
        PathDriveType,
        "path.drive_type",
        Text,
        W,
        Path,
        "The drive type of the file's volume, as the OS reports it (#328):\n`fixed`, `removable`, `network`, `cd_rom` or `ram_disk`. An\n`unknown` drive type is a missing fact."
    ),
    (
        PathBus,
        "path.bus",
        Text,
        W,
        Path,
        "The bus of the disk the file's volume is on (#328): `usb`, `sata`,\n`nvme`, `scsi`, `sd`, `virtual`, `file_backed_virtual`, `iscsi` and\nso on. An `unknown` bus is a missing fact."
    ),
    (
        PathIsUnc,
        "path.is_unc",
        Bool,
        W,
        _,
        "Whether the file is on a network share: its path, or the other form\nof it (a mapped drive's UNC path), is a UNC path (#328)."
    ),
    (
        PathIsAds,
        "path.is_ads",
        Bool,
        W,
        _,
        "Whether the object is an alternate data stream of a file (#328)."
    ),
    (
        PathShare,
        "path.share",
        Text,
        W,
        Path,
        "The `\\\\server\\share` a file on a network share is under (#328),\nfrom its UNC path. A file on no share has none, so `equals` does not\nmatch it."
    ),
    (
        PathUserCanChangeAcl,
        "path.user_can_change_acl",
        Bool,
        W,
        _,
        "Whether some non-administrator may change the permissions or the\nowner of the file or a directory above it (#328)."
    ),
    (
        MetaDetectedType,
        "meta.detected_type",
        Text,
        W,
        Meta,
        "What the file's content is, from its bytes (#30, #328): `pe`,\n`msi`, `script`, `zip`, `lnk`, `text` and so on, in\n`palisade-fileid`'s names. `unknown` is a missing fact."
    ),
    (
        MetaExtensionType,
        "meta.extension_type",
        Text,
        W,
        Meta,
        "What the file's name claims it is, from its extension (#30, #328):\none of the [`Self::MetaDetectedType`] names, or `none` (no\nextension), `inert` (a document or media extension) or `other`. A\nPE renamed to `.pdf` has `meta.detected_type` `pe` and\n`meta.extension_type` `inert`."
    ),
    (
        EnvVar,
        "env.var",
        ProbeValue,
        _,
        Env,
        "Context (#329): the value of the environment variable `target` in\nthe process's environment block. User-controlled: a user sets their\nown environment, so it can only narrow a rule."
    ),
    (
        RegKey,
        "reg.key",
        Presence,
        _,
        _,
        "Context (#329): whether the registry key `target` exists, such as\n`HKLM\\\\Software\\\\Vendor\\\\App`. Keys under `HKCU`, `HKU` and\n`HKCR` are user-controlled."
    ),
    (
        RegValue,
        "reg.value",
        ProbeValue,
        _,
        Reg,
        "Context (#329): the registry value `value_name` (unset: the key's\ndefault value) of the key `target`. A `REG_DWORD` or `REG_QWORD` is\na number, which `eq` to `between` compare; text is compared as\ntext. Values under `HKCU`, `HKU` and `HKCR` are user-controlled."
    ),
    (
        FsFile,
        "fs.file",
        Presence,
        _,
        _,
        "Context (#329): whether the file `target` exists. User-controlled:\nwhether a user can create or remove a file depends on where it is,\nwhich a policy cannot see, so every file-system test is treated as\none a user may control (ADR 0018)."
    ),
    (
        FsFolder,
        "fs.folder",
        Presence,
        _,
        _,
        "Context (#329): whether the folder `target` exists. User-controlled,\nas `fs.file`."
    ),
    (
        ProcessCommandLine,
        "process.command_line",
        Text,
        _,
        Process,
        "Context (#329): the command line the process was started with, as\nthe agent captured it at creation. Attacker-controlled: whoever\nstarts a process chooses its arguments, so it can only narrow a\nrule."
    ),
    (
        ProcessArgv,
        "process.argv",
        Text,
        _,
        Process,
        "Context (#329): the process's arguments, split as\n`CommandLineToArgvW` splits them. With `arg_index`, the argument at\nthat position (0 is the program name, -1 the last); without it, any\nargument after the program name. Attacker-controlled, as\n`process.command_line`."
    ),
    (
        ParentPath,
        "parent.path",
        Text,
        _,
        Process,
        "Context (#74, #75): the immediate parent process's normalised image path."
    ),
    (
        ParentFileName,
        "parent.file_name",
        Text,
        _,
        Process,
        "Context (#74, #75): the immediate parent process's image file name."
    ),
    (
        ParentHashSha256,
        "parent.hash_sha256",
        Text,
        _,
        Process,
        "Context (#74, #75): the immediate parent process image's SHA-256 hash."
    ),
    (
        ParentPublisher,
        "parent.publisher",
        Text,
        _,
        Signer,
        "Context (#74, #75): the immediate parent process image's trusted signer publisher."
    ),
    (
        GrandparentPath,
        "grandparent.path",
        Text,
        _,
        Process,
        "Context (#74, #75): the grandparent process's normalised image path."
    ),
    (
        GrandparentFileName,
        "grandparent.file_name",
        Text,
        _,
        Process,
        "Context (#74, #75): the grandparent process's image file name."
    ),
    (
        GrandparentHashSha256,
        "grandparent.hash_sha256",
        Text,
        _,
        Process,
        "Context (#74, #75): the grandparent process image's SHA-256 hash."
    ),
    (
        GrandparentPublisher,
        "grandparent.publisher",
        Text,
        _,
        Signer,
        "Context (#74, #75): the grandparent process image's trusted signer publisher."
    ),
    (
        HashScriptNormalisedSha256,
        "hash.script_normalised_sha256",
        Hash(64),
        S,
        _,
        "SHA-256 of script text after stripping a UTF-8/UTF-16 BOM and normalising CRLF/CR to LF (#92, #95)."
    ),
    (
        ScriptType,
        "script.type",
        Text,
        W,
        Meta,
        "The script type slug from the Palisade script registry, such as `powershell`, `vbscript`, `python` or `java_archive` (#92)."
    ),
    (
        ScriptProcessor,
        "script.processor",
        Text,
        W,
        Meta,
        "The resolved script processor/interpreter identifier, such as `powershell`, `cscript`, `mshta`, `python` or `java` (#92)."
    ),
    (
        PythonModule,
        "python.module",
        Text,
        W,
        Meta,
        "The Python module name invoked via `python -m <module>` (#98). Combine with an interpreter path or signer."
    ),
    (
        ProcessParam,
        "process.param",
        Text,
        _,
        Process,
        "Context (#99): canonicalised named parameters parsed from the process command line (PowerShell abbreviations and Unicode dashes resolved, formatted as `Name` and `Name=Value`). Attacker-controlled."
    ),
    (
        ProcessDecodedCmdline,
        "process.decoded_cmdline",
        Text,
        _,
        Process,
        "Context (#99): Base64-decoded payload text extracted from `-EncodedCommand` or `-EncodedArguments` (UTF-16LE or UTF-8). Attacker-controlled."
    ),
    (
        ProcessArgCount,
        "process.arg_count",
        Number,
        _,
        _,
        "Context (#99): number of command-line arguments after the program name. Attacker-controlled."
    ),
    (
        CreatorPath,
        "creator.path",
        Text,
        _,
        Process,
        "Context (#100): spoof-aware creating process's normalised image path (recorded separately from declared parent when `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` is used)."
    ),
    (
        CreatorFileName,
        "creator.file_name",
        Text,
        _,
        Process,
        "Context (#100): spoof-aware creating process's image file name."
    ),
    (
        CreatorHashSha256,
        "creator.hash_sha256",
        Text,
        _,
        Process,
        "Context (#100): spoof-aware creating process image's SHA-256 hash."
    ),
    (
        CreatorPublisher,
        "creator.publisher",
        Text,
        _,
        Signer,
        "Context (#100): spoof-aware creating process image's trusted signer publisher."
    ),
    (
        LogicalParentPath,
        "logical_parent.path",
        Text,
        _,
        Process,
        "Context (#100): out-of-tree logical parent process's normalised image path (correlated across COM, WMI or Task Scheduler launches)."
    ),
    (
        LogicalParentFileName,
        "logical_parent.file_name",
        Text,
        _,
        Process,
        "Context (#100): out-of-tree logical parent process's image file name."
    ),
    (
        LogicalParentHashSha256,
        "logical_parent.hash_sha256",
        Text,
        _,
        Process,
        "Context (#100): out-of-tree logical parent process image's SHA-256 hash."
    ),
    (
        LogicalParentPublisher,
        "logical_parent.publisher",
        Text,
        _,
        Signer,
        "Context (#100): out-of-tree logical parent process image's trusted signer publisher."
    ),
    (
        AnyAncestorPath,
        "any_ancestor.path",
        Text,
        _,
        Process,
        "Context (#100): normalised image path of any ancestor process up to depth 16."
    ),
    (
        AnyAncestorFileName,
        "any_ancestor.file_name",
        Text,
        _,
        Process,
        "Context (#100): image file name of any ancestor process up to depth 16."
    ),
    (
        AnyAncestorHashSha256,
        "any_ancestor.hash_sha256",
        Text,
        _,
        Process,
        "Context (#100): SHA-256 hash of any ancestor process image up to depth 16."
    ),
    (
        AnyAncestorPublisher,
        "any_ancestor.publisher",
        Text,
        _,
        Signer,
        "Context (#100): trusted signer publisher of any ancestor process image up to depth 16."
    ),
);

impl Field {
    /// Whether the field tests the immediate parent process context (#74, #75).
    #[must_use]
    pub const fn is_parent_context(self) -> bool {
        matches!(
            self,
            Self::ParentPath
                | Self::ParentFileName
                | Self::ParentHashSha256
                | Self::ParentPublisher
        )
    }

    /// Whether the field tests the grandparent process context (#74, #75).
    #[must_use]
    pub const fn is_grandparent_context(self) -> bool {
        matches!(
            self,
            Self::GrandparentPath
                | Self::GrandparentFileName
                | Self::GrandparentHashSha256
                | Self::GrandparentPublisher
        )
    }

    /// Whether the field tests the spoof-aware creating process context (#100).
    #[must_use]
    pub const fn is_creator_context(self) -> bool {
        matches!(
            self,
            Self::CreatorPath
                | Self::CreatorFileName
                | Self::CreatorHashSha256
                | Self::CreatorPublisher
        )
    }

    /// Whether the field tests the out-of-tree logical parent process context (#100).
    #[must_use]
    pub const fn is_logical_parent_context(self) -> bool {
        matches!(
            self,
            Self::LogicalParentPath
                | Self::LogicalParentFileName
                | Self::LogicalParentHashSha256
                | Self::LogicalParentPublisher
        )
    }

    /// Whether the field tests any ancestor process up to depth 16 (#100).
    #[must_use]
    pub const fn is_any_ancestor_context(self) -> bool {
        matches!(
            self,
            Self::AnyAncestorPath
                | Self::AnyAncestorFileName
                | Self::AnyAncestorHashSha256
                | Self::AnyAncestorPublisher
        )
    }

    /// Whether the field is read from [`crate::facts::SignerFact`].
    #[must_use]
    pub const fn is_signer(self) -> bool {
        matches!(
            self,
            Self::SignerPublisher
                | Self::SignerIssuer
                | Self::SignerLeafThumbprint
                | Self::SignerLeafThumbprintSha1
                | Self::SignerPca
                | Self::SignerRootThumbprint
                | Self::SignerRootThumbprintSha1
                | Self::SignerTbsHash
                | Self::SignerEku
                | Self::SignerSpkiSha256
        )
    }

    /// Whether the field describes path location metadata from [`crate::facts::PathFact`] (#328).
    #[must_use]
    pub const fn is_path_location(self) -> bool {
        matches!(
            self,
            Self::PathDriveType
                | Self::PathBus
                | Self::PathIsUnc
                | Self::PathIsAds
                | Self::PathShare
                | Self::PathUserCanChangeAcl
        )
    }

    /// Whether `signer.position` applies (`signer.tbs_hash` or `signer.spki_sha256`).
    #[must_use]
    pub const fn has_position(self) -> bool {
        matches!(self, Self::SignerTbsHash | Self::SignerSpkiSha256)
    }

    /// How costly this field's fact is to collect (#33, #329).
    #[must_use]
    pub const fn cost_class(self) -> CostClass {
        match self {
            Self::EnvVar | Self::RegKey | Self::RegValue => CostClass::Warm,
            Self::FsFile | Self::FsFolder => CostClass::Cold,
            _ => CostClass::Hot,
        }
    }

    /// Whether the field probes a `target` (`env.*`, `reg.*`, `fs.*`, #329).
    #[must_use]
    pub const fn is_probe(self) -> bool {
        matches!(
            self,
            Self::EnvVar | Self::RegKey | Self::RegValue | Self::FsFile | Self::FsFolder
        )
    }

    /// Whether the field describes evaluation context rather than object identity (#33).
    #[must_use]
    pub const fn is_context(self) -> bool {
        self.strength().is_none()
    }

    /// Whether this is a collision-prone hash (ADR 0008).
    #[must_use]
    pub const fn is_weak_hash(self) -> bool {
        matches!(
            self,
            Self::HashSha1
                | Self::HashMd5
                | Self::HashAuthenticodeSha1
                | Self::HashPageSha1
                | Self::SignerLeafThumbprintSha1
                | Self::SignerRootThumbprintSha1
        )
    }
}

macro_rules! define_operators {
    ($(($var:ident, $doc:literal)),* $(,)?) => {
        #[doc = "How a criterion compares the fact with its values (#32). Positive\noperators match if any value matches; negative operators (`not_*`)\nmatch if no value does, and never match a fact that is unknown."]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
        #[serde(rename_all = "snake_case")]
        pub enum Operator { $(#[doc = $doc] $var,)* }

        impl Operator {
            /// Every operator, in declaration order.
            pub const ALL: [Self; 37] = [$(Self::$var,)*];
        }
    };
}

define_operators!(
    (Equals, "Equal to any value."),
    (NotEquals, "Equal to none of the values."),
    (
        StartsWith,
        "Starts with any value. On paths, the value must end at a component\nboundary: `C:\\Tools` does not match `C:\\ToolsX`."
    ),
    (EndsWith, "Ends with any value."),
    (Contains, "Contains any value."),
    (NotContains, "Contains none of the values."),
    (Wildcard, "Matches any wildcard pattern."),
    (NotWildcard, "Matches none of the wildcard patterns."),
    (
        Regex,
        "Matches any regular expression. Anchored at both ends, and run by a\nlinear-time engine without look-around or backreferences."
    ),
    (NotRegex, "Matches none of the regular expressions."),
    (VersionEq, "Version equal to any value."),
    (VersionGt, "Version greater than the value."),
    (VersionGe, "Version greater than or equal to the value."),
    (VersionLt, "Version less than the value."),
    (VersionLe, "Version less than or equal to the value."),
    (
        VersionBetween,
        "Version within `[min, max]`, both inclusive. Takes exactly two\nvalues, the minimum first."
    ),
    (MemberOf, "The set holds any of the values (#33)."),
    (NotMemberOf, "The set holds none of the values (#33)."),
    (IsTrue, "The fact is true. Takes no values (#33)."),
    (
        IsFalse,
        "The fact is false. Takes no values (#33). On an unknown fact it is\nunknown, like every other test."
    ),
    (Eq, "Number, level or date equal to any value (#32)."),
    (
        Ne,
        "Number, level or date equal to none of the values (#32)."
    ),
    (Gt, "Greater than the value (#32)."),
    (Ge, "Greater than or equal to the value (#32)."),
    (Lt, "Less than the value (#32)."),
    (Le, "Less than or equal to the value (#32)."),
    (
        Between,
        "Within `[min, max]`, both inclusive. Takes exactly two values, the\nminimum first (#32)."
    ),
    (
        IpInCidr,
        "The address is in any of the CIDR blocks, such as `10.0.0.0/8` or\n`2001:db8::/32` (#32). On a set of addresses, any address may be."
    ),
    (
        IpBetween,
        "The address is in any of the ranges, written `first-last` or, for\nIPv4, `a.b.c.first-last` (#32)."
    ),
    (
        IpWildcard,
        "The IPv4 address matches any whole-octet pattern, such as `10.*.*.*`\n(#32)."
    ),
    (
        AnyOf,
        "The set holds at least one of the values (#32). The same test as\n`member_of`."
    ),
    (AllOf, "The set holds every one of the values (#32)."),
    (
        WeekdayIn,
        "The day of the week is any of the values, `mon` to `sun` (#32)."
    ),
    (
        TimeBetween,
        "The time of day is within `[start, end)`, both `HH:MM`. A window\nwhose end is before its start wraps midnight: `22:00` to `06:00`\n(#32)."
    ),
    (
        DateBetween,
        "The date is within `[from, to]`, both `YYYY-MM-DD` and inclusive\n(#32)."
    ),
    (
        Exists,
        "What the criterion's `target` names exists (#329). Takes no values."
    ),
    (
        NotExists,
        "What the criterion's `target` names does not exist (#329). Takes no\nvalues. Unknown when the agent did not look, like every negation."
    ),
);

impl Operator {
    /// Whether this is a positive test (only positive tests identify an object).
    #[must_use]
    pub const fn is_positive(self) -> bool {
        !matches!(
            self,
            Self::NotEquals
                | Self::NotContains
                | Self::NotWildcard
                | Self::NotRegex
                | Self::NotMemberOf
                | Self::Ne
                | Self::NotExists
        )
    }

    /// The positive counterpart of a negated operator, or `self` if already positive.
    #[must_use]
    pub const fn positive(self) -> Self {
        match self {
            Self::NotEquals => Self::Equals,
            Self::NotContains => Self::Contains,
            Self::NotWildcard => Self::Wildcard,
            Self::NotRegex => Self::Regex,
            Self::NotMemberOf => Self::MemberOf,
            Self::Ne => Self::Eq,
            Self::NotExists => Self::Exists,
            other => other,
        }
    }

    /// Whether the operator compares versions.
    #[must_use]
    pub const fn is_version(self) -> bool {
        matches!(
            self,
            Self::VersionEq
                | Self::VersionGt
                | Self::VersionGe
                | Self::VersionLt
                | Self::VersionLe
                | Self::VersionBetween
        )
    }

    /// Whether the operator compares text.
    #[must_use]
    pub const fn is_text(self) -> bool {
        matches!(
            self,
            Self::Equals
                | Self::NotEquals
                | Self::StartsWith
                | Self::EndsWith
                | Self::Contains
                | Self::NotContains
                | Self::Wildcard
                | Self::NotWildcard
                | Self::Regex
                | Self::NotRegex
        )
    }

    /// Whether the operator orders values (`eq` to `between`).
    #[must_use]
    pub const fn is_ordered(self) -> bool {
        matches!(
            self,
            Self::Eq | Self::Ne | Self::Gt | Self::Ge | Self::Lt | Self::Le | Self::Between
        )
    }

    /// Whether the operator tests IP addresses.
    #[must_use]
    pub const fn is_network(self) -> bool {
        matches!(self, Self::IpInCidr | Self::IpBetween | Self::IpWildcard)
    }

    /// Whether the operator tests membership of a set.
    #[must_use]
    pub const fn is_set(self) -> bool {
        matches!(
            self,
            Self::MemberOf | Self::NotMemberOf | Self::AnyOf | Self::AllOf
        )
    }

    /// Whether the operator takes regular expressions.
    #[must_use]
    pub const fn is_regex(self) -> bool {
        matches!(self, Self::Regex | Self::NotRegex)
    }

    /// The smallest and largest number of values the operator takes.
    #[must_use]
    pub const fn value_count(self) -> (usize, usize) {
        match self {
            Self::VersionGt
            | Self::VersionGe
            | Self::VersionLt
            | Self::VersionLe
            | Self::Gt
            | Self::Ge
            | Self::Lt
            | Self::Le => (1, 1),
            Self::VersionBetween | Self::Between | Self::TimeBetween | Self::DateBetween => (2, 2),
            Self::IsTrue | Self::IsFalse | Self::Exists | Self::NotExists => (0, 0),
            _ => (1, super::limits::MAX_VALUES_PER_CRITERION),
        }
    }

    /// Whether the operator is valid on a field of `class` (#32).
    #[must_use]
    pub const fn applies_to(self, class: FieldClass) -> bool {
        match class {
            FieldClass::Hash { .. }
            | FieldClass::Digest
            | FieldClass::Sid
            | FieldClass::SessionType
            | FieldClass::Guid
            | FieldClass::DistinguishedName => {
                matches!(self, Self::Equals | Self::NotEquals)
            }
            FieldClass::Path | FieldClass::FileName | FieldClass::Text => self.is_text(),
            FieldClass::PrincipalName => self.is_text() && !self.is_regex(),
            FieldClass::Version => {
                self.is_version() || matches!(self, Self::Equals | Self::NotEquals)
            }
            FieldClass::PrincipalSet
            | FieldClass::TagSet
            | FieldClass::NameSet
            | FieldClass::MacSet
            | FieldClass::OidSet => self.is_set(),
            FieldClass::Bool => matches!(self, Self::IsTrue | Self::IsFalse),
            FieldClass::Number | FieldClass::IntegrityLevel => self.is_ordered(),
            FieldClass::Date => self.is_ordered() || matches!(self, Self::DateBetween),
            FieldClass::Ip => self.is_network() || matches!(self, Self::Equals | Self::NotEquals),
            FieldClass::IpSet => self.is_network() || self.is_set(),
            FieldClass::Weekday => matches!(self, Self::WeekdayIn),
            FieldClass::TimeOfDay => matches!(self, Self::TimeBetween),
            FieldClass::Presence => matches!(self, Self::Exists | Self::NotExists),
            FieldClass::ProbeValue => {
                self.is_text()
                    || self.is_ordered()
                    || matches!(self, Self::Exists | Self::NotExists)
            }
        }
    }

    /// Whether the operator is valid on `field`.
    #[must_use]
    pub const fn applies_to_field(self, field: Field) -> bool {
        self.applies_to(field.class())
    }
}

fn values_by_operator(schema: &mut schemars::Schema) {
    let rule = serde_json::json!({
        "if": {
            "anyOf": [
                { "properties": { "operator": { "enum": ["is_true", "is_false", "exists", "not_exists"] } }, "required": ["operator"] },
                { "required": ["set"], "properties": { "set": { "type": "object" } } }
            ]
        },
        "then": { "properties": { "values": { "maxItems": 0 } } },
        "else": { "properties": { "values": { "minItems": 1 } }, "required": ["values"] }
    });
    schema.insert("allOf".to_owned(), serde_json::Value::Array(vec![rule]));
}
