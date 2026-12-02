//! Match trees and identity criteria.
//!
//! This module defines the shape of a match tree (#30, #33), the identity
//! fields a criterion can test with their strength (#31), the context fields
//! that describe the user, device and session (#33), and the operators with
//! their compatibility table (#32). How a criterion is matched against facts
//! is in [`crate::ops`], and how a whole tree is evaluated is in
//! [`crate::condition`]. New fields and operators are added as enum variants.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A condition tree (#33).
///
/// Each node is an object with exactly one key: `all`, `any`, `not`,
/// `criterion` or `ref`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Match {
    /// Matches when every child matches. Needs at least one child, except
    /// as the whole match of a `catch_all` rule, where an empty `all`
    /// matches every object (#329).
    All(#[schemars(length(min = 1))] Vec<Match>),
    /// Matches when any child matches. Needs at least one child.
    Any(#[schemars(length(min = 1))] Vec<Match>),
    /// Matches when the child does not.
    Not(Box<Match>),
    /// One test of one fact.
    Criterion(Criterion),
    /// A reference to a reusable match fragment or application definition
    /// in a library (#37), by ID and an optional version pin. A policy
    /// document that is evaluated never holds one: the hierarchy replaces
    /// every reference with the tree it names when it builds the effective
    /// policy, and validation rejects one that is left (`unresolved_ref`).
    Ref(crate::library::LibraryRef),
}

impl Match {
    /// The nesting depth: a single criterion has depth 1.
    ///
    /// Iterative, so a hostile, very deep tree cannot overflow the stack.
    #[must_use]
    pub fn depth(&self) -> usize {
        let mut deepest = 0;
        let mut stack = vec![(self, 1usize)];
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

// The derived `Drop` would recurse through `Box` and `Vec`. JSON input is
// bounded by serde_json's recursion limit, but trees built in code or by
// other deserialisers are not, so drop iteratively.
impl Drop for Match {
    fn drop(&mut self) {
        let mut stack = Vec::new();
        take_children(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            take_children(&mut node, &mut stack);
        }
    }
}

/// Moves a node's children onto `stack`, leaving the node childless.
fn take_children(node: &mut Match, stack: &mut Vec<Match>) {
    match node {
        Match::All(children) | Match::Any(children) => stack.append(children),
        Match::Not(child) => stack.push(core::mem::replace(child.as_mut(), Match::All(Vec::new()))),
        Match::Criterion(_) | Match::Ref(_) => {}
    }
}

/// A test of one fact about the object or its context: `field operator
/// values`.
///
/// Values are combined with OR for positive operators and with AND for
/// negative ones (#32): `not_contains [a, b]` means neither `a` nor `b`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = values_by_operator)]
pub struct Criterion {
    /// The fact being tested.
    pub field: Field,
    /// How it is compared.
    pub operator: Operator,
    /// 1 to 25 values. Each is at most 2048 bytes of UTF-8; the schema can
    /// only bound the length in characters, so validation checks the bytes.
    /// `is_true` and `is_false` take no values, and the key may be left out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 25), inner(length(min = 1, max = 2048)))]
    pub values: Vec<String>,
    /// Compare strings case-sensitively. Unset means the field's default
    /// (#32), which is case-insensitive for every field defined so far.
    /// Only text, paths, file names, account names and tags have a case;
    /// other fields (hashes, versions, SIDs, group sets, yes-or-no facts and
    /// session types) reject this option.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_sensitive: Option<bool>,
    /// Only for `regex` and `not_regex`: `false` lets the pattern match
    /// anywhere in the fact instead of the whole fact (#32). Unset means
    /// `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchored: Option<bool>,
    /// Only for positive tests of `path.full`: `true` lets a value that
    /// names no alternate data stream also match a stream of a file it
    /// matches, so `C:\\Tools\\*` matches `C:\\Tools\\a.exe:s` (#32).
    /// Unset means `false`: a stream is its own object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_ads: Option<bool>,
    /// Only for `user.ou` and `device.ou`: `true` also matches objects in
    /// every organisational unit below the named one (#33). Unset means
    /// `false`: the object must be directly in it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_sub_ous: Option<bool>,
    /// Only in a mandatory blocklist: when the fact is unknown, this
    /// criterion counts towards the deny applying (`match`, or `no_match`
    /// under an odd number of `not` nodes), so the shipped blocklists fail
    /// closed (#32, #87). Unset means `false`.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub safety_critical: bool,
    /// Only for `signer.*` fields: which signatures take part, and what
    /// each must also satisfy (#31). The options bind to the signature the
    /// field is read from, so `min_key_bits` on a publisher test needs the
    /// publisher's own signature to have the key size. Unset means every
    /// option's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<Box<SignerOptions>>,
    /// Only for `env.*`, `reg.*` and `fs.*` fields, which need it: what the
    /// criterion probes (#329). An environment variable's name; a registry
    /// key, starting with its hive (`HKLM`, `HKCU`, `HKU` or `HKCR`, or
    /// the long names); or a drive or UNC path, with no wildcard or stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 2048))]
    pub target: Option<String>,
    /// Only for `reg.value`: the name of the value. Unset means the key's
    /// default value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 2048))]
    pub value_name: Option<String>,
    /// Only for `process.argv`: the argument tested, from the start (0 is
    /// the program name) or, when negative, from the end (-1 is the last).
    /// Unset means any argument after the program name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = -255, max = 255))]
    pub arg_index: Option<i16>,
    /// When the agent refreshes what this criterion probes (#33, #329).
    /// Required on a `cold` field (`fs.*`), allowed on a `warm` one
    /// (`env.*`, `reg.*`), and not applicable to a `hot` one. Unset on a
    /// warm field means every decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluate: Option<Cadence>,
    /// Only for `member_of` and `not_member_of` on a SHA-256 hash field
    /// (`hash.sha256`, `hash.authenticode_sha256`, `hash.page_sha256`,
    /// `hash.msi_fuzzy_sha256`): the library hash set the fact is tested
    /// against (#368), by ID and pinned version, instead of `values`. The
    /// hierarchy pins `latest` to the version it resolves; a bundle carries
    /// the set itself. A set the evaluator does not have at that version,
    /// for that field, is unknown, so it never lets an allow match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<crate::library::LibraryRef>,
}

/// How costly a field's fact is to collect at decision time (#33, #329).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CostClass {
    /// Already in memory when a decision starts: the object's identity,
    /// the token, the device and session, the time and the command line.
    Hot,
    /// A cached lookup: an environment block or the registry.
    Warm,
    /// A lookup that may wait on a disk or the network: the file system.
    Cold,
}

/// When the agent refreshes a probed fact (#33, #329). The result is cached
/// in the context until then.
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
    /// A criterion with every option unset. Build criteria with this, so
    /// that options added in later minor versions do not break the code.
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

    /// A test of `field` against the library hash set `set` (#368):
    /// `member_of`, or `not_member_of` when `negated`.
    #[must_use]
    pub fn in_hash_set(field: Field, set: crate::library::LibraryRef, negated: bool) -> Self {
        let operator = if negated {
            Operator::NotMemberOf
        } else {
            Operator::MemberOf
        };
        Self {
            set: Some(set),
            ..Self::new(field, operator, Vec::<String>::new())
        }
    }

    /// Whether this criterion tests a library hash set (#368).
    #[must_use]
    pub const fn is_set_test(&self) -> bool {
        self.set.is_some()
    }

    /// How many values the criterion takes: [`Operator::value_count`], or
    /// none for a set test, whose entries are the set's.
    #[must_use]
    pub const fn value_count(&self) -> (usize, usize) {
        if self.set.is_some() {
            (0, 0)
        } else {
            self.operator.value_count()
        }
    }

    /// Whether the operator is valid on the field: the class table, and
    /// `member_of` or `not_member_of` for a set test on a hash field.
    #[must_use]
    pub const fn operator_fits(&self) -> bool {
        if self.set.is_some() {
            crate::hashset::field_allowed(self.field)
                && matches!(self.operator, Operator::MemberOf | Operator::NotMemberOf)
        } else {
            self.operator.applies_to_field(self.field)
        }
    }

    /// A criterion that probes `target` (#329): an `env.*`, `reg.*` or
    /// `fs.*` field.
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

/// The options of a signer criterion (#31).
///
/// A signer criterion matches if any signature that takes part satisfies
/// it. A signature takes part when its status is accepted, it comes from
/// the chosen source and has the chosen index, and it meets every
/// constraint here (`signed_after`, `countersigned`, `min_key_bits` and
/// `disallowed_algorithms`). A constraint whose fact is unknown makes that
/// signature's result unknown, never a match.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignerOptions {
    /// Only for `signer.publisher`: the part of the leaf subject compared.
    /// Unset means `cn`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<SubjectComponent>,
    /// Only for `signer.tbs_hash` and `signer.spki_sha256`: where in the
    /// chain the certificate must be. Unset means `any`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<TbsPosition>,
    /// The signature statuses that can match. Unset means `valid`,
    /// `valid_expired_timestamped` and `catalog_signed`. `digest_mismatch`
    /// cannot be listed: see `allow_digest_mismatch`. Validation warns when
    /// a rule that lets an object run accepts any other status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 6))]
    pub accept_status: Option<Vec<crate::facts::SignerStatus>>,
    /// Let a signature whose signed digest does not match the file take
    /// part: the file was changed after it was signed. Validation always
    /// warns about it. Unset means `false`.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub allow_digest_mismatch: bool,
    /// Where the signature must come from. Unset means `any`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SignerSource>,
    /// Only the signature at this index, counted from 0 among the
    /// signatures of `source`: 0 is the primary embedded signature, 1 the
    /// first nested one. Unset means any signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(max = MAX_SIGNATURE_INDEX))]
    pub signature_index: Option<u8>,
    /// A trusted timestamp must show that the signature was made at or
    /// after this instant: an RFC 3339 time with an offset, such as
    /// `2024-01-01T00:00:00Z`. A signature with no trusted timestamp is
    /// unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 64))]
    pub signed_after: Option<String>,
    /// The signature must carry an RFC 3161 timestamp that verifies.
    /// Unset means `false`: no requirement.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub countersigned: bool,
    /// Every key in the signature's chain must be at least this strong, in
    /// RSA-equivalent bits (see [`crate::facts::KeyFact::rsa_equivalent_bits`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = MAX_KEY_BITS))]
    pub min_key_bits: Option<u32>,
    /// The signature must use none of these digest algorithms, in the
    /// file digest, the signer information or any certificate of its chain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 6))]
    pub disallowed_algorithms: Vec<crate::facts::DigestAlgorithm>,
}

/// The largest `signature_index`.
pub const MAX_SIGNATURE_INDEX: u8 = 63;

/// The largest `min_key_bits`.
pub const MAX_KEY_BITS: u32 = 16_384;

/// The part of the leaf certificate's subject that `signer.publisher`
/// compares (#31).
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

/// Where the certificate of a `signer.tbs_hash` or `signer.spki_sha256`
/// test must be (#31, #318).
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

/// The identity facts a criterion can test (#31).
///
/// This is the part of the #31 catalogue that has a matcher: hashes, the
/// signer and its certificates, the path and the version resource. The
/// other families (packaged apps, installers, ownership, origin and process
/// relationships) arrive in later minor versions, each with its facts and
/// matcher.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub enum Field {
    /// SHA-256 of the whole file. The primary identity (ADR 0008).
    #[serde(rename = "hash.sha256")]
    HashSha256,
    /// SHA-384 of the whole file.
    #[serde(rename = "hash.sha384")]
    HashSha384,
    /// SHA-512 of the whole file.
    #[serde(rename = "hash.sha512")]
    HashSha512,
    /// SHA-256 Authenticode image hash: the PE image without its checksum,
    /// security directory entry and certificate table.
    #[serde(rename = "hash.authenticode_sha256")]
    HashAuthenticodeSha256,
    /// SHA-1 Authenticode image hash. Compatibility only (ADR 0008).
    #[serde(rename = "hash.authenticode_sha1")]
    HashAuthenticodeSha1,
    /// SHA-256 hash of the first page of the image, for OS-native policy
    /// formats. It covers only that page, so it is a weak identity alone.
    #[serde(rename = "hash.page_sha256")]
    HashPageSha256,
    /// SHA-1 hash of the first page of the image. Compatibility only
    /// (ADR 0008).
    #[serde(rename = "hash.page_sha1")]
    HashPageSha1,
    /// SHA-256 of an installer package with its timestamps left out, so
    /// rebuilds of the same content share one value (#3).
    #[serde(rename = "hash.msi_fuzzy_sha256")]
    HashMsiFuzzySha256,
    /// SHA-1 of the whole file. Compatibility only (ADR 0008).
    #[serde(rename = "hash.sha1")]
    HashSha1,
    /// MD5 of the whole file. Compatibility only (ADR 0008).
    #[serde(rename = "hash.md5")]
    HashMd5,
    /// The leaf signer's subject common name.
    #[serde(rename = "signer.publisher")]
    SignerPublisher,
    /// The common name of the leaf certificate's issuer.
    #[serde(rename = "signer.issuer")]
    SignerIssuer,
    /// The SHA-256 thumbprint of the leaf certificate.
    #[serde(rename = "signer.leaf_thumbprint")]
    SignerLeafThumbprint,
    /// The normalised full path.
    #[serde(rename = "path.full")]
    PathFull,
    /// The parent directory.
    #[serde(rename = "path.directory")]
    PathDirectory,
    /// The on-disk file name.
    #[serde(rename = "path.file_name")]
    PathFileName,
    /// The file extension, without its leading dot.
    #[serde(rename = "path.extension")]
    PathExtension,
    /// The original file name from the version resource.
    #[serde(rename = "meta.original_filename")]
    MetaOriginalFilename,
    /// The internal name from the version resource.
    #[serde(rename = "meta.internal_name")]
    MetaInternalName,
    /// The file description from the version resource.
    #[serde(rename = "meta.file_description")]
    MetaFileDescription,
    /// The product name from the version resource.
    #[serde(rename = "meta.product_name")]
    MetaProductName,
    /// The company name from the version resource.
    #[serde(rename = "meta.company_name")]
    MetaCompanyName,
    /// The file version from the version resource.
    #[serde(rename = "meta.file_version")]
    MetaFileVersion,
    /// The product version from the version resource.
    #[serde(rename = "meta.product_version")]
    MetaProductVersion,
    /// Context (#33): the SID of the user the process runs as.
    #[serde(rename = "user.sid")]
    UserSid,
    /// Context (#33): the user's account name, as `DOMAIN\user` or as a
    /// user principal name (`user@example.org`). Either form can match.
    /// Regular expressions are not allowed: match principals by SID where
    /// you can (#32).
    #[serde(rename = "user.name")]
    UserName,
    /// Context (#33): the groups in the user's token, as SIDs, and the
    /// user's cloud-directory groups, as object IDs.
    #[serde(rename = "user.groups")]
    UserGroups,
    /// Context (#33): the SID of the user's primary group.
    #[serde(rename = "user.primary_group")]
    UserPrimaryGroup,
    /// Context (#33): the token holds the local Administrators group,
    /// enabled or filtered by UAC.
    #[serde(rename = "user.is_admin")]
    UserIsAdmin,
    /// Context (#33): the token is elevated.
    #[serde(rename = "user.is_elevated")]
    UserIsElevated,
    /// Context (#33): the user is a service account.
    #[serde(rename = "user.is_service_account")]
    UserIsServiceAccount,
    /// Context (#33): the user is the local system account.
    #[serde(rename = "user.is_system")]
    UserIsSystem,
    /// Context (#33): the device's host name.
    #[serde(rename = "device.hostname")]
    DeviceHostname,
    /// Context (#33): the device's fully qualified domain name.
    #[serde(rename = "device.fqdn")]
    DeviceFqdn,
    /// Context (#33): the DNS name of the device's domain.
    #[serde(rename = "device.domain")]
    DeviceDomain,
    /// Context (#33): the device's NetBIOS name.
    #[serde(rename = "device.netbios")]
    DeviceNetbios,
    /// Context (#33): the directory site the device is in.
    #[serde(rename = "device.ad_site")]
    DeviceAdSite,
    /// Context (#33): the device's computer groups, as SIDs, and its
    /// cloud-directory device groups, as object IDs.
    #[serde(rename = "device.groups")]
    DeviceGroups,
    /// Context (#33): the Palisade tags assigned to the device.
    #[serde(rename = "device.tags")]
    DeviceTags,
    /// Context (#33): the operating system version.
    #[serde(rename = "device.os_version")]
    DeviceOsVersion,
    /// Context (#33): the operating system edition.
    #[serde(rename = "device.os_edition")]
    DeviceOsEdition,
    /// Context (#33): the processor architecture, such as `x64` or `arm64`.
    #[serde(rename = "device.arch")]
    DeviceArch,
    /// Context (#33): the device runs a server edition.
    #[serde(rename = "device.is_server")]
    DeviceIsServer,
    /// Context (#33): the device is a domain controller.
    #[serde(rename = "device.is_domain_controller")]
    DeviceIsDomainController,
    /// Context (#33): the device is a laptop.
    #[serde(rename = "device.is_laptop")]
    DeviceIsLaptop,
    /// Context (#33): the device is a virtual desktop.
    #[serde(rename = "device.is_vdi")]
    DeviceIsVdi,
    /// Context (#33): the device is a multi-session terminal server.
    #[serde(rename = "device.is_terminal_server")]
    DeviceIsTerminalServer,
    /// Context (#33): how the session was started: `console`, `rdp`,
    /// `remote_shell`, `service`, `batch` or `network`.
    #[serde(rename = "session.type")]
    SessionType,
    /// Context (#33): the host name of the client connected to the session,
    /// on a multi-session host.
    #[serde(rename = "session.client_hostname")]
    SessionClientHostname,
    /// Context (#33): the session is remote.
    #[serde(rename = "session.is_remote")]
    SessionIsRemote,
    /// Context (#33): the integrity level of the process token: `untrusted`,
    /// `low`, `medium`, `medium_plus`, `high`, `system` or `protected`.
    /// Ordered, so `ge` and `le` compare levels.
    #[serde(rename = "user.integrity_level")]
    UserIntegrityLevel,
    /// Context (#33): the organisational unit of the user's directory
    /// object, as a distinguished name such as `OU=Finance,DC=corp,DC=example`.
    /// With `include_sub_ous`, units below it match too.
    #[serde(rename = "user.ou")]
    UserOu,
    /// Context (#33): the organisational unit of the device's directory
    /// object, as for `user.ou`.
    #[serde(rename = "device.ou")]
    DeviceOu,
    /// Context (#33): the operating system build number, such as `22631`.
    #[serde(rename = "device.os_build")]
    DeviceOsBuild,
    /// Context (#33): the session ID.
    #[serde(rename = "session.id")]
    SessionId,
    /// Context (#33): the IP address of the client connected to the
    /// session, on a multi-session host.
    #[serde(rename = "session.client_ip")]
    SessionClientIp,
    /// Context (#33): every local interface address. A network test
    /// (`ip_in_cidr`, `ip_between`, `ip_wildcard`) matches if any address
    /// does; a set test holds the addresses as a set, so `all_of` needs
    /// every listed address to be present.
    #[serde(rename = "net.ip")]
    NetIp,
    /// Context (#33): every local interface MAC address.
    #[serde(rename = "net.mac")]
    NetMac,
    /// Context (#33): every connection-specific DNS suffix.
    #[serde(rename = "net.dns_suffix")]
    NetDnsSuffix,
    /// Context (#33): the device can reach its server now.
    #[serde(rename = "net.connected_to_server")]
    NetConnectedToServer,
    /// Context (#33, #38): the names of the network locations the device is
    /// in, such as `corporate`, `remote` or `offline`.
    #[serde(rename = "net.location")]
    NetLocation,
    /// Context (#33): the day of the week of the evaluation, as `mon` to
    /// `sun`, in the clock the policy's `time_zone_basis` names.
    #[serde(rename = "time.weekday")]
    TimeWeekday,
    /// Context (#33): the time of day of the evaluation, as `HH:MM`, in the
    /// policy's clock.
    #[serde(rename = "time.local_time")]
    TimeLocalTime,
    /// Context (#33): the date of the evaluation, as `YYYY-MM-DD`, in the
    /// policy's clock.
    #[serde(rename = "time.date")]
    TimeDate,
    /// The SHA-1 thumbprint of the leaf certificate. Compatibility only
    /// (ADR 0008).
    #[serde(rename = "signer.leaf_thumbprint_sha1")]
    SignerLeafThumbprintSha1,
    /// The subject common name of the highest certificate below the root,
    /// as the signature provides it: the PCA.
    #[serde(rename = "signer.pca")]
    SignerPca,
    /// The SHA-256 thumbprint of the chain's root certificate.
    #[serde(rename = "signer.root_thumbprint")]
    SignerRootThumbprint,
    /// The SHA-1 thumbprint of the chain's root certificate. Compatibility
    /// only (ADR 0008).
    #[serde(rename = "signer.root_thumbprint_sha1")]
    SignerRootThumbprintSha1,
    /// The hash of a chain certificate's `tbsCertificate`, under the
    /// certificate's own signature digest (40, 64, 96 or 128 hex digits).
    /// It identifies that one certificate: the `tbsCertificate` includes
    /// the serial number and the validity period (RFC 5280), so a
    /// certificate reissued with the same key has another TBS hash, and
    /// each issue needs its own rule; `signer.spki_sha256` names the key
    /// across every certificate that carries it. `signer.position` says
    /// which certificate. A 40-digit (SHA-1) value is compatibility only
    /// (ADR 0008).
    #[serde(rename = "signer.tbs_hash")]
    SignerTbsHash,
    /// The extended key usages of the leaf certificate, as dotted OIDs,
    /// such as `1.3.6.1.5.5.7.3.3` (code signing). A leaf without the
    /// extension has none.
    #[serde(rename = "signer.eku")]
    SignerEku,
    /// The SHA-256 of a chain certificate's DER `SubjectPublicKeyInfo`: its
    /// public key (#318). Unlike the TBS hash it stays the same when a
    /// certificate is reissued for the same key, so a deny on a stolen
    /// key's hash also blocks every reissue. `signer.position` says which
    /// certificate. A key above the leaf belongs to a certificate
    /// authority, which vouches for everything it signs.
    #[serde(rename = "signer.spki_sha256")]
    SignerSpkiSha256,
    /// The `LegalCopyright` string from the version resource (#328).
    #[serde(rename = "meta.legal_copyright")]
    MetaLegalCopyright,
    /// The language and code page of the version-resource block the other
    /// `meta.*` strings were read from, as its key is written: eight hex
    /// digits, such as `040904b0` (#328).
    #[serde(rename = "meta.language")]
    MetaLanguage,
    /// The file's effective name (#328): the first of the original file
    /// name, internal name, file description and product name that the
    /// version resource has, or the name on disk when it has none.
    #[serde(rename = "meta.file_name_fallback")]
    MetaFileNameFallback,
    /// The file's size in bytes, as a whole number (#328).
    #[serde(rename = "meta.file_size")]
    MetaFileSize,
    /// The PE image's COFF machine, by name: `i386`, `amd64`, `arm64`,
    /// `arm64_ec`, `arm64_x`, `arm_nt` and so on (#328).
    #[serde(rename = "meta.pe_machine")]
    MetaPeMachine,
    /// The PE image's subsystem, by name: `windows_gui`, `windows_cui`,
    /// `native`, `efi_application` and so on (#328).
    #[serde(rename = "meta.pe_subsystem")]
    MetaPeSubsystem,
    /// Whether the PE image is a .NET assembly: it has a CLR runtime header
    /// (#328).
    #[serde(rename = "meta.is_dotnet")]
    MetaIsDotnet,
    /// The signed package manifest's family name. Pair with the trusted publisher (#78).
    #[serde(rename = "package.family_name")]
    PackageFamilyName,
    /// A Windows Installer package's `ProductCode` (#328), a GUID. Compared
    /// as a GUID: braces and case do not matter.
    #[serde(rename = "msi.product_code")]
    MsiProductCode,
    /// A Windows Installer package's `UpgradeCode` (#328), a GUID shared by
    /// every version of a product.
    #[serde(rename = "msi.upgrade_code")]
    MsiUpgradeCode,
    /// A Windows Installer package's `ProductName` (#328). Free text the
    /// author chooses.
    #[serde(rename = "msi.product_name")]
    MsiProductName,
    /// A Windows Installer package's `Manufacturer` (#328). Free text the
    /// author chooses: never a publisher.
    #[serde(rename = "msi.manufacturer")]
    MsiManufacturer,
    /// A Windows Installer package's `ProductVersion` (#328).
    #[serde(rename = "msi.product_version")]
    MsiProductVersion,
    /// A Windows Installer package's `PackageCode` (#328): the GUID of one
    /// build of the package.
    #[serde(rename = "msi.package_code")]
    MsiPackageCode,
    /// The drive type of the file's volume, as the OS reports it (#328):
    /// `fixed`, `removable`, `network`, `cd_rom` or `ram_disk`. An
    /// `unknown` drive type is a missing fact.
    #[serde(rename = "path.drive_type")]
    PathDriveType,
    /// The bus of the disk the file's volume is on (#328): `usb`, `sata`,
    /// `nvme`, `scsi`, `sd`, `virtual`, `file_backed_virtual`, `iscsi` and
    /// so on. An `unknown` bus is a missing fact.
    #[serde(rename = "path.bus")]
    PathBus,
    /// Whether the file is on a network share: its path, or the other form
    /// of it (a mapped drive's UNC path), is a UNC path (#328).
    #[serde(rename = "path.is_unc")]
    PathIsUnc,
    /// Whether the object is an alternate data stream of a file (#328).
    #[serde(rename = "path.is_ads")]
    PathIsAds,
    /// The `\\server\share` a file on a network share is under (#328),
    /// from its UNC path. A file on no share has none, so `equals` does not
    /// match it.
    #[serde(rename = "path.share")]
    PathShare,
    /// Whether some non-administrator may change the permissions or the
    /// owner of the file or a directory above it (#328).
    #[serde(rename = "path.user_can_change_acl")]
    PathUserCanChangeAcl,
    /// What the file's content is, from its bytes (#30, #328): `pe`,
    /// `msi`, `script`, `zip`, `lnk`, `text` and so on, in
    /// `palisade-fileid`'s names. `unknown` is a missing fact.
    #[serde(rename = "meta.detected_type")]
    MetaDetectedType,
    /// What the file's name claims it is, from its extension (#30, #328):
    /// one of the [`Self::MetaDetectedType`] names, or `none` (no
    /// extension), `inert` (a document or media extension) or `other`. A
    /// PE renamed to `.pdf` has `meta.detected_type` `pe` and
    /// `meta.extension_type` `inert`.
    #[serde(rename = "meta.extension_type")]
    MetaExtensionType,
    /// Context (#329): the value of the environment variable `target` in
    /// the process's environment block. User-controlled: a user sets their
    /// own environment, so it can only narrow a rule.
    #[serde(rename = "env.var")]
    EnvVar,
    /// Context (#329): whether the registry key `target` exists, such as
    /// `HKLM\\Software\\Vendor\\App`. Keys under `HKCU`, `HKU` and
    /// `HKCR` are user-controlled.
    #[serde(rename = "reg.key")]
    RegKey,
    /// Context (#329): the registry value `value_name` (unset: the key's
    /// default value) of the key `target`. A `REG_DWORD` or `REG_QWORD` is
    /// a number, which `eq` to `between` compare; text is compared as
    /// text. Values under `HKCU`, `HKU` and `HKCR` are user-controlled.
    #[serde(rename = "reg.value")]
    RegValue,
    /// Context (#329): whether the file `target` exists. User-controlled:
    /// whether a user can create or remove a file depends on where it is,
    /// which a policy cannot see, so every file-system test is treated as
    /// one a user may control (ADR 0018).
    #[serde(rename = "fs.file")]
    FsFile,
    /// Context (#329): whether the folder `target` exists. User-controlled,
    /// as `fs.file`.
    #[serde(rename = "fs.folder")]
    FsFolder,
    /// Context (#329): the command line the process was started with, as
    /// the agent captured it at creation. Attacker-controlled: whoever
    /// starts a process chooses its arguments, so it can only narrow a
    /// rule.
    #[serde(rename = "process.command_line")]
    ProcessCommandLine,
    /// Context (#329): the process's arguments, split as
    /// `CommandLineToArgvW` splits them. With `arg_index`, the argument at
    /// that position (0 is the program name, -1 the last); without it, any
    /// argument after the program name. Attacker-controlled, as
    /// `process.command_line`.
    #[serde(rename = "process.argv")]
    ProcessArgv,
    /// Context (#74, #75): the immediate parent process's normalised image path.
    #[serde(rename = "parent.path")]
    ParentPath,
    /// Context (#74, #75): the immediate parent process's image file name.
    #[serde(rename = "parent.file_name")]
    ParentFileName,
    /// Context (#74, #75): the immediate parent process image's SHA-256 hash.
    #[serde(rename = "parent.hash_sha256")]
    ParentHashSha256,
    /// Context (#74, #75): the immediate parent process image's trusted signer publisher.
    #[serde(rename = "parent.publisher")]
    ParentPublisher,
    /// Context (#74, #75): the grandparent process's normalised image path.
    #[serde(rename = "grandparent.path")]
    GrandparentPath,
    /// Context (#74, #75): the grandparent process's image file name.
    #[serde(rename = "grandparent.file_name")]
    GrandparentFileName,
    /// Context (#74, #75): the grandparent process image's SHA-256 hash.
    #[serde(rename = "grandparent.hash_sha256")]
    GrandparentHashSha256,
    /// Context (#74, #75): the grandparent process image's trusted signer publisher.
    #[serde(rename = "grandparent.publisher")]
    GrandparentPublisher,
}

/// The type of a field's value, which decides the operators it accepts and
/// how values are compared (#32).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldClass {
    /// A hexadecimal digest of a fixed length.
    Hash {
        /// The number of hex digits.
        hex_len: usize,
    },
    /// A full path or a directory: normalised before comparison, and the
    /// only class with path variables and the recursive `**` wildcard.
    Path,
    /// One path component, such as a file name or an extension.
    FileName,
    /// Free text, such as a signer name.
    Text,
    /// A dotted version number.
    Version,
    /// A principal's account name (#33): text, without regular
    /// expressions (#32).
    PrincipalName,
    /// One security identifier, such as `S-1-5-32-544` (#33).
    Sid,
    /// A set of principals: SIDs, and cloud-directory object IDs (#33).
    PrincipalSet,
    /// A set of tags (#33).
    TagSet,
    /// A yes-or-no fact (#33).
    Bool,
    /// The type of a session (#33).
    SessionType,
    /// A whole number, such as a build number or a session ID (#32).
    Number,
    /// A token integrity level, ordered from `untrusted` to `protected` (#33).
    IntegrityLevel,
    /// A directory distinguished name (#33): compared component by component.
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
    /// A hexadecimal digest of 40, 64, 96 or 128 digits: SHA-1 to SHA-512,
    /// as a certificate's signature algorithm chose (#31).
    Digest,
    /// A set of object identifiers, in dotted form (#31).
    OidSet,
    /// A GUID, such as `{12345678-9ABC-DEF0-1234-56789ABCDEF0}`, compared
    /// with or without braces, in either case (#328).
    Guid,
    /// Whether something the criterion's `target` names exists: a registry
    /// key, a file or a folder (#329). Only `exists` and `not_exists`.
    Presence,
    /// A value the criterion's `target` names, which may be absent: an
    /// environment variable or a registry value (#329). `exists`,
    /// `not_exists`, the text operators, and `eq` to `between` for a
    /// number.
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

/// How firmly a criterion identifies an object (#31). Ordered from weakest
/// to strongest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Strength {
    /// Attributes anyone can set or copy: file names, extensions, version
    /// resource strings, a first-page hash, or a certificate authority
    /// alone (an issuer, a PCA, a root thumbprint or an EKU), which vouches
    /// for every file it signs.
    Weak,
    /// Identities that rest on a trust decision: a publisher, or a path,
    /// which an allow rule only trusts where users cannot write (#32).
    Medium,
    /// Collision-resistant hashes of the content or the signing
    /// certificate.
    Strong,
}

impl Field {
    /// Every field, in declaration order.
    pub const ALL: [Self; 108] = [
        Self::HashSha256,
        Self::HashSha384,
        Self::HashSha512,
        Self::HashAuthenticodeSha256,
        Self::HashAuthenticodeSha1,
        Self::HashPageSha256,
        Self::HashPageSha1,
        Self::HashMsiFuzzySha256,
        Self::HashSha1,
        Self::HashMd5,
        Self::SignerPublisher,
        Self::SignerIssuer,
        Self::SignerLeafThumbprint,
        Self::PathFull,
        Self::PathDirectory,
        Self::PathFileName,
        Self::PathExtension,
        Self::MetaOriginalFilename,
        Self::MetaInternalName,
        Self::MetaFileDescription,
        Self::MetaProductName,
        Self::MetaCompanyName,
        Self::MetaFileVersion,
        Self::MetaProductVersion,
        Self::UserSid,
        Self::UserName,
        Self::UserGroups,
        Self::UserPrimaryGroup,
        Self::UserIsAdmin,
        Self::UserIsElevated,
        Self::UserIsServiceAccount,
        Self::UserIsSystem,
        Self::DeviceHostname,
        Self::DeviceFqdn,
        Self::DeviceDomain,
        Self::DeviceNetbios,
        Self::DeviceAdSite,
        Self::DeviceGroups,
        Self::DeviceTags,
        Self::DeviceOsVersion,
        Self::DeviceOsEdition,
        Self::DeviceArch,
        Self::DeviceIsServer,
        Self::DeviceIsDomainController,
        Self::DeviceIsLaptop,
        Self::DeviceIsVdi,
        Self::DeviceIsTerminalServer,
        Self::SessionType,
        Self::SessionClientHostname,
        Self::SessionIsRemote,
        Self::UserIntegrityLevel,
        Self::UserOu,
        Self::DeviceOu,
        Self::DeviceOsBuild,
        Self::SessionId,
        Self::SessionClientIp,
        Self::NetIp,
        Self::NetMac,
        Self::NetDnsSuffix,
        Self::NetConnectedToServer,
        Self::NetLocation,
        Self::TimeWeekday,
        Self::TimeLocalTime,
        Self::TimeDate,
        Self::SignerLeafThumbprintSha1,
        Self::SignerPca,
        Self::SignerRootThumbprint,
        Self::SignerRootThumbprintSha1,
        Self::SignerTbsHash,
        Self::SignerEku,
        Self::SignerSpkiSha256,
        Self::MetaLegalCopyright,
        Self::MetaLanguage,
        Self::MetaFileNameFallback,
        Self::MetaFileSize,
        Self::MetaPeMachine,
        Self::MetaPeSubsystem,
        Self::MetaIsDotnet,
        Self::PackageFamilyName,
        Self::MsiProductCode,
        Self::MsiUpgradeCode,
        Self::MsiProductName,
        Self::MsiManufacturer,
        Self::MsiProductVersion,
        Self::MsiPackageCode,
        Self::PathDriveType,
        Self::PathBus,
        Self::PathIsUnc,
        Self::PathIsAds,
        Self::PathShare,
        Self::PathUserCanChangeAcl,
        Self::MetaDetectedType,
        Self::MetaExtensionType,
        Self::EnvVar,
        Self::RegKey,
        Self::RegValue,
        Self::FsFile,
        Self::FsFolder,
        Self::ProcessCommandLine,
        Self::ProcessArgv,
        Self::ParentPath,
        Self::ParentFileName,
        Self::ParentHashSha256,
        Self::ParentPublisher,
        Self::GrandparentPath,
        Self::GrandparentFileName,
        Self::GrandparentHashSha256,
        Self::GrandparentPublisher,
    ];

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

    /// Whether the field is read from the object's signatures
    /// ([`crate::facts::SignerFact`]), so the `signer` options apply.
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

    /// Whether the field describes where the object's path is, and is
    /// read from [`crate::facts::PathFact`] rather than stored by field
    /// (#328): the volume's drive type and bus, whether the path is on a
    /// share or names a stream, the share, and whether users may change its
    /// permissions. None of them identifies an object.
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

    /// Whether the field names a chain certificate that the
    /// `signer.position` option chooses: `signer.tbs_hash` and
    /// `signer.spki_sha256`.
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

    /// Whether the field probes the system at a `target` (#329): an
    /// environment variable, a registry key or value, a file or a folder.
    #[must_use]
    pub const fn is_probe(self) -> bool {
        matches!(
            self,
            Self::EnvVar | Self::RegKey | Self::RegValue | Self::FsFile | Self::FsFolder
        )
    }

    /// Whether the field describes the context of an evaluation (the user,
    /// device or session) rather than the object (#33). A context field
    /// never identifies an object.
    #[must_use]
    pub const fn is_context(self) -> bool {
        self.strength().is_none()
    }

    /// The field family used to look up [`super::PolicySettings::case_sensitivity_defaults`]
    /// (#328), or `None` when the field has no case (`!self.class().has_case()`).
    #[must_use]
    pub const fn case_family(self) -> Option<super::CaseSensitivityFamily> {
        use super::CaseSensitivityFamily as F;
        match self {
            Self::PathFull
            | Self::PathDirectory
            | Self::PathFileName
            | Self::PathExtension
            | Self::PathDriveType
            | Self::PathBus
            | Self::PathShare => Some(F::Path),
            Self::SignerPublisher
            | Self::SignerIssuer
            | Self::SignerPca
            | Self::ParentPublisher
            | Self::GrandparentPublisher => Some(F::Signer),
            Self::MetaOriginalFilename
            | Self::MetaInternalName
            | Self::MetaFileDescription
            | Self::MetaProductName
            | Self::MetaCompanyName
            | Self::MetaLegalCopyright
            | Self::MetaLanguage
            | Self::MetaFileNameFallback
            | Self::MetaPeMachine
            | Self::MetaPeSubsystem
            | Self::MetaDetectedType
            | Self::MetaExtensionType
            | Self::PackageFamilyName => Some(F::Meta),
            Self::MsiProductName | Self::MsiManufacturer => Some(F::Msi),
            Self::UserName => Some(F::User),
            Self::DeviceHostname
            | Self::DeviceFqdn
            | Self::DeviceDomain
            | Self::DeviceNetbios
            | Self::DeviceAdSite
            | Self::DeviceTags
            | Self::DeviceOsEdition
            | Self::DeviceArch => Some(F::Device),
            Self::SessionClientHostname => Some(F::Session),
            Self::NetDnsSuffix | Self::NetLocation => Some(F::Net),
            Self::ProcessCommandLine
            | Self::ProcessArgv
            | Self::ParentPath
            | Self::ParentFileName
            | Self::ParentHashSha256
            | Self::GrandparentPath
            | Self::GrandparentFileName
            | Self::GrandparentHashSha256 => Some(F::Process),
            Self::EnvVar => Some(F::Env),
            Self::RegValue => Some(F::Reg),
            _ => None,
        }
    }

    /// The type of this field's value.
    #[must_use]
    pub const fn class(self) -> FieldClass {
        match self {
            Self::HashSha256
            | Self::HashAuthenticodeSha256
            | Self::HashPageSha256
            | Self::HashMsiFuzzySha256
            | Self::SignerLeafThumbprint
            | Self::SignerRootThumbprint
            | Self::SignerSpkiSha256 => FieldClass::Hash { hex_len: 64 },
            Self::HashSha384 => FieldClass::Hash { hex_len: 96 },
            Self::HashSha512 => FieldClass::Hash { hex_len: 128 },
            Self::HashAuthenticodeSha1
            | Self::HashPageSha1
            | Self::HashSha1
            | Self::SignerLeafThumbprintSha1
            | Self::SignerRootThumbprintSha1 => FieldClass::Hash { hex_len: 40 },
            Self::HashMd5 => FieldClass::Hash { hex_len: 32 },
            Self::PathFull | Self::PathDirectory => FieldClass::Path,
            Self::PathFileName | Self::PathExtension => FieldClass::FileName,
            Self::SignerPublisher
            | Self::SignerIssuer
            | Self::SignerPca
            | Self::MetaOriginalFilename
            | Self::MetaInternalName
            | Self::MetaFileDescription
            | Self::MetaProductName
            | Self::MetaCompanyName
            | Self::DeviceHostname
            | Self::DeviceFqdn
            | Self::DeviceDomain
            | Self::DeviceNetbios
            | Self::DeviceAdSite
            | Self::DeviceOsEdition
            | Self::DeviceArch
            | Self::SessionClientHostname => FieldClass::Text,
            Self::MetaFileVersion | Self::MetaProductVersion | Self::DeviceOsVersion => {
                FieldClass::Version
            }
            Self::UserName => FieldClass::PrincipalName,
            Self::UserSid | Self::UserPrimaryGroup => FieldClass::Sid,
            Self::UserGroups | Self::DeviceGroups => FieldClass::PrincipalSet,
            Self::DeviceTags => FieldClass::TagSet,
            Self::UserIsAdmin
            | Self::UserIsElevated
            | Self::UserIsServiceAccount
            | Self::UserIsSystem
            | Self::DeviceIsServer
            | Self::DeviceIsDomainController
            | Self::DeviceIsLaptop
            | Self::DeviceIsVdi
            | Self::DeviceIsTerminalServer
            | Self::SessionIsRemote
            | Self::NetConnectedToServer => FieldClass::Bool,
            Self::SessionType => FieldClass::SessionType,
            Self::DeviceOsBuild | Self::SessionId => FieldClass::Number,
            Self::UserIntegrityLevel => FieldClass::IntegrityLevel,
            Self::UserOu | Self::DeviceOu => FieldClass::DistinguishedName,
            Self::SessionClientIp => FieldClass::Ip,
            Self::NetIp => FieldClass::IpSet,
            Self::NetMac => FieldClass::MacSet,
            Self::NetDnsSuffix | Self::NetLocation => FieldClass::NameSet,
            Self::TimeWeekday => FieldClass::Weekday,
            Self::TimeLocalTime => FieldClass::TimeOfDay,
            Self::TimeDate => FieldClass::Date,
            Self::SignerTbsHash => FieldClass::Digest,
            Self::MetaLegalCopyright
            | Self::MetaLanguage
            | Self::MetaFileNameFallback
            | Self::MetaPeMachine
            | Self::MetaPeSubsystem
            | Self::MsiProductName
            | Self::MsiManufacturer
            | Self::PackageFamilyName => FieldClass::Text,
            Self::MetaFileSize => FieldClass::Number,
            Self::MetaIsDotnet => FieldClass::Bool,
            Self::MsiProductCode | Self::MsiUpgradeCode | Self::MsiPackageCode => FieldClass::Guid,
            Self::MsiProductVersion => FieldClass::Version,
            Self::PathDriveType
            | Self::PathBus
            | Self::PathShare
            | Self::MetaDetectedType
            | Self::MetaExtensionType => FieldClass::Text,
            Self::PathIsUnc | Self::PathIsAds | Self::PathUserCanChangeAcl => FieldClass::Bool,
            Self::SignerEku => FieldClass::OidSet,
            Self::RegKey | Self::FsFile | Self::FsFolder => FieldClass::Presence,
            Self::EnvVar | Self::RegValue => FieldClass::ProbeValue,
            Self::ProcessCommandLine
            | Self::ProcessArgv
            | Self::ParentPath
            | Self::ParentFileName
            | Self::ParentHashSha256
            | Self::ParentPublisher
            | Self::GrandparentPath
            | Self::GrandparentFileName
            | Self::GrandparentHashSha256
            | Self::GrandparentPublisher => FieldClass::Text,
        }
    }

    /// Whether this is a collision-prone hash that must never be the only
    /// identity of an allow rule (ADR 0008).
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

    /// How firmly a positive test of this field identifies an object (#31).
    /// `None` for a context field (#33), which identifies no object.
    ///
    /// A certificate authority vouches for every file it signs, so the
    /// issuer, the PCA, the root thumbprint and the EKUs are weak alone.
    /// A TBS hash is strong here, as #31 rates it, and so is a key hash
    /// (#318); validation counts either that may name a CA certificate
    /// (`position` other than `leaf`) as weak in a rule that lets an object
    /// run. A leaf key hash names whoever holds the private key, across
    /// every certificate issued for it.
    #[must_use]
    pub const fn strength(self) -> Option<Strength> {
        Some(match self {
            Self::HashSha256
            | Self::HashSha384
            | Self::HashSha512
            | Self::HashAuthenticodeSha256
            | Self::HashMsiFuzzySha256
            | Self::SignerLeafThumbprint
            | Self::SignerTbsHash
            | Self::SignerSpkiSha256 => Strength::Strong,
            Self::SignerPublisher | Self::PathFull | Self::PathDirectory => Strength::Medium,
            Self::HashAuthenticodeSha1
            | Self::HashPageSha256
            | Self::HashPageSha1
            | Self::HashSha1
            | Self::HashMd5
            | Self::SignerIssuer
            | Self::SignerPca
            | Self::SignerRootThumbprint
            | Self::SignerLeafThumbprintSha1
            | Self::SignerRootThumbprintSha1
            | Self::SignerEku
            | Self::PathFileName
            | Self::PathExtension
            | Self::MetaOriginalFilename
            | Self::MetaInternalName
            | Self::MetaFileDescription
            | Self::MetaProductName
            | Self::MetaCompanyName
            | Self::MetaFileVersion
            | Self::MetaProductVersion
            | Self::MetaLegalCopyright
            | Self::MetaLanguage
            | Self::MetaFileNameFallback
            | Self::MetaFileSize
            | Self::MetaPeMachine
            | Self::MetaPeSubsystem
            | Self::MetaIsDotnet
            | Self::PackageFamilyName
            | Self::MsiProductCode
            | Self::MsiUpgradeCode
            | Self::MsiProductName
            | Self::MsiManufacturer
            | Self::MsiProductVersion
            | Self::MsiPackageCode
            | Self::PathDriveType
            | Self::PathBus
            | Self::PathIsUnc
            | Self::PathIsAds
            | Self::PathShare
            | Self::PathUserCanChangeAcl
            | Self::MetaDetectedType
            | Self::MetaExtensionType => Strength::Weak,
            Self::UserSid
            | Self::UserName
            | Self::UserGroups
            | Self::UserPrimaryGroup
            | Self::UserIsAdmin
            | Self::UserIsElevated
            | Self::UserIsServiceAccount
            | Self::UserIsSystem
            | Self::DeviceHostname
            | Self::DeviceFqdn
            | Self::DeviceDomain
            | Self::DeviceNetbios
            | Self::DeviceAdSite
            | Self::DeviceGroups
            | Self::DeviceTags
            | Self::DeviceOsVersion
            | Self::DeviceOsEdition
            | Self::DeviceArch
            | Self::DeviceIsServer
            | Self::DeviceIsDomainController
            | Self::DeviceIsLaptop
            | Self::DeviceIsVdi
            | Self::DeviceIsTerminalServer
            | Self::SessionType
            | Self::SessionClientHostname
            | Self::SessionIsRemote
            | Self::UserIntegrityLevel
            | Self::UserOu
            | Self::DeviceOu
            | Self::DeviceOsBuild
            | Self::SessionId
            | Self::SessionClientIp
            | Self::NetIp
            | Self::NetMac
            | Self::NetDnsSuffix
            | Self::NetConnectedToServer
            | Self::NetLocation
            | Self::TimeWeekday
            | Self::TimeLocalTime
            | Self::TimeDate
            | Self::EnvVar
            | Self::RegKey
            | Self::RegValue
            | Self::FsFile
            | Self::FsFolder
            | Self::ProcessCommandLine
            | Self::ProcessArgv
            | Self::ParentPath
            | Self::ParentFileName
            | Self::ParentHashSha256
            | Self::ParentPublisher
            | Self::GrandparentPath
            | Self::GrandparentFileName
            | Self::GrandparentHashSha256
            | Self::GrandparentPublisher => return None,
        })
    }
}

/// How a criterion compares the fact with its values (#32). Positive
/// operators match if any value matches; negative operators (`not_*`)
/// match if no value does, and never match a fact that is unknown.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Operator {
    /// Equal to any value.
    Equals,
    /// Equal to none of the values.
    NotEquals,
    /// Starts with any value. On paths, the value must end at a component
    /// boundary: `C:\Tools` does not match `C:\ToolsX`.
    StartsWith,
    /// Ends with any value.
    EndsWith,
    /// Contains any value.
    Contains,
    /// Contains none of the values.
    NotContains,
    /// Matches any wildcard pattern.
    Wildcard,
    /// Matches none of the wildcard patterns.
    NotWildcard,
    /// Matches any regular expression. Anchored at both ends, and run by a
    /// linear-time engine without look-around or backreferences.
    Regex,
    /// Matches none of the regular expressions.
    NotRegex,
    /// Version equal to any value.
    VersionEq,
    /// Version greater than the value.
    VersionGt,
    /// Version greater than or equal to the value.
    VersionGe,
    /// Version less than the value.
    VersionLt,
    /// Version less than or equal to the value.
    VersionLe,
    /// Version within `[min, max]`, both inclusive. Takes exactly two
    /// values, the minimum first.
    VersionBetween,
    /// The set holds any of the values (#33).
    MemberOf,
    /// The set holds none of the values (#33).
    NotMemberOf,
    /// The fact is true. Takes no values (#33).
    IsTrue,
    /// The fact is false. Takes no values (#33). On an unknown fact it is
    /// unknown, like every other test.
    IsFalse,
    /// Number, level or date equal to any value (#32).
    Eq,
    /// Number, level or date equal to none of the values (#32).
    Ne,
    /// Greater than the value (#32).
    Gt,
    /// Greater than or equal to the value (#32).
    Ge,
    /// Less than the value (#32).
    Lt,
    /// Less than or equal to the value (#32).
    Le,
    /// Within `[min, max]`, both inclusive. Takes exactly two values, the
    /// minimum first (#32).
    Between,
    /// The address is in any of the CIDR blocks, such as `10.0.0.0/8` or
    /// `2001:db8::/32` (#32). On a set of addresses, any address may be.
    IpInCidr,
    /// The address is in any of the ranges, written `first-last` or, for
    /// IPv4, `a.b.c.first-last` (#32).
    IpBetween,
    /// The IPv4 address matches any whole-octet pattern, such as `10.*.*.*`
    /// (#32).
    IpWildcard,
    /// The set holds at least one of the values (#32). The same test as
    /// `member_of`.
    AnyOf,
    /// The set holds every one of the values (#32).
    AllOf,
    /// The day of the week is any of the values, `mon` to `sun` (#32).
    WeekdayIn,
    /// The time of day is within `[start, end)`, both `HH:MM`. A window
    /// whose end is before its start wraps midnight: `22:00` to `06:00`
    /// (#32).
    TimeBetween,
    /// The date is within `[from, to]`, both `YYYY-MM-DD` and inclusive
    /// (#32).
    DateBetween,
    /// What the criterion's `target` names exists (#329). Takes no values.
    Exists,
    /// What the criterion's `target` names does not exist (#329). Takes no
    /// values. Unknown when the agent did not look, like every negation.
    NotExists,
}

impl Operator {
    /// Whether a match means the fact equals or resembles a value, as opposed
    /// to a negative test such as `not_equals`. Only positive tests identify
    /// an object.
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

    /// The positive operator that this one negates, or the operator itself
    /// if it is positive. `not_contains` gives `contains`.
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

    /// Whether the operator compares text: the operators of path, file
    /// name and text fields.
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

    /// Whether the operator orders values: `eq` to `between`.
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

    /// Whether the operator is valid on a field of this class: the static
    /// compatibility table of #32.
    #[must_use]
    pub const fn applies_to(self, class: FieldClass) -> bool {
        match class {
            FieldClass::Hash { .. }
            | FieldClass::Digest
            | FieldClass::Sid
            | FieldClass::SessionType
            | FieldClass::Guid => {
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
            FieldClass::DistinguishedName => matches!(self, Self::Equals | Self::NotEquals),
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

    /// Whether the operator is valid on this field: the class table of
    /// [`Self::applies_to`].
    #[must_use]
    pub const fn applies_to_field(self, field: Field) -> bool {
        self.applies_to(field.class())
    }

    /// Every operator, in declaration order.
    pub const ALL: [Self; 37] = [
        Self::Equals,
        Self::NotEquals,
        Self::StartsWith,
        Self::EndsWith,
        Self::Contains,
        Self::NotContains,
        Self::Wildcard,
        Self::NotWildcard,
        Self::Regex,
        Self::NotRegex,
        Self::VersionEq,
        Self::VersionGt,
        Self::VersionGe,
        Self::VersionLt,
        Self::VersionLe,
        Self::VersionBetween,
        Self::MemberOf,
        Self::NotMemberOf,
        Self::IsTrue,
        Self::IsFalse,
        Self::Eq,
        Self::Ne,
        Self::Gt,
        Self::Ge,
        Self::Lt,
        Self::Le,
        Self::Between,
        Self::IpInCidr,
        Self::IpBetween,
        Self::IpWildcard,
        Self::AnyOf,
        Self::AllOf,
        Self::WeekdayIn,
        Self::TimeBetween,
        Self::DateBetween,
        Self::Exists,
        Self::NotExists,
    ];
}

/// Adds to the generated schema of [`Criterion`] what the derive cannot
/// say: `is_true` and `is_false` take no values, and every other operator
/// needs at least one. Validation checks the exact count per operator.
fn values_by_operator(schema: &mut schemars::Schema) {
    let rule = serde_json::json!({
        "if": {
            "anyOf": [
                {
                    "properties": { "operator": { "enum": ["is_true", "is_false", "exists", "not_exists"] } },
                    "required": ["operator"]
                },
                {
                    "required": ["set"],
                    "properties": { "set": { "type": "object" } }
                }
            ]
        },
        "then": { "properties": { "values": { "maxItems": 0 } } },
        "else": {
            "properties": { "values": { "minItems": 1 } },
            "required": ["values"]
        }
    });
    schema.insert("allOf".to_owned(), serde_json::Value::Array(vec![rule]));
}
