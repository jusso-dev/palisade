//! Pure-Rust OS code integrity binary (`.cip` / `.p7b`) compiler, decompiler
//! and policy fingerprint inspector (#84).
//!
//! Implements the little-endian reverse-engineered binary layout for format
//! versions 1 through 9, including optional ASN.1 DER PKCS#7 SignedData
//! unwrapping (pure Rust, `#![forbid(unsafe_code)]`, bounded allocations).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use palisade_core::Guid;
use palisade_core::codeintegrity::{
    HvciOptions, LEGACY_ENTERPRISE_POLICY_TYPE_ID, RuleOption, VersionEx, decode_header_flags,
    header_flags_from_supplementals, options_to_header_flags,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::native::ci::ir::{
    AllowedSigner, AppSetting, CertRoot, CiPolicy, DeniedSigner, Eku, FileRule, FileRuleKind,
    IdGenerator, MIN_HASH_ALG_NONE, OpaqueBinarySection, Origin, PolicyFormat, PolicyType, Setting,
    SettingValue, Signer, SignerSet, SigningScenario,
};
use crate::native::{hex_decode, hex_encode_lower, hex_encode_upper};

/// Expected `HeaderLength` field value (`0x40`; total header with the 4-byte
/// length field itself is `0x44` bytes).
pub const CIP_HEADER_LENGTH: i32 = 0x40;
/// Total byte length of the fixed `.cip` header (`0x44` = 68 bytes).
pub const CIP_HEADER_TOTAL_BYTES: usize = 0x44;
/// Maximum input size accepted by [`decompile_cip`] (64 MiB).
pub const MAX_CIP_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of entries in any single `.cip` section (bounds allocation).
pub const MAX_SECTION_ITEMS: usize = 250_000;
/// Maximum byte length of a single string or blob in `.cip` (4 MiB).
pub const MAX_FIELD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum cumulative decoded string bytes across `AppSettings` in `.cip` (64 MiB).
pub const MAX_APP_SETTINGS_BYTES: usize = 64 * 1024 * 1024;

/// Windows FILETIME epoch offset relative to Unix epoch (1601-01-01 to 1970-01-01),
/// in 100-nanosecond ticks.
const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: u64 = 10_000_000;

/// Supported `.cip` binary format versions (`1..=9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(i32)]
pub enum FormatVersion {
    /// Version 1.
    V1 = 1,
    /// Version 2.
    V2 = 2,
    /// Version 3 (adds max file version, AppIDs, SignTimeAfter).
    V3 = 3,
    /// Version 4 (adds InternalName, FileDescription, ProductName).
    V4 = 4,
    /// Version 5 (adds PackageFamilyName, PackageVersion).
    V5 = 5,
    /// Version 6 (adds PolicyID, BasePolicyID, SupplementalPolicySigners).
    V6 = 6,
    /// Version 7 (adds FilePath).
    V7 = 7,
    /// Version 8 (adds AppSettings).
    V8 = 8,
    /// Version 9, which current OS converters write. It adds a counted
    /// section that is empty in every policy without AppID tags.
    V9 = 9,
}

impl FormatVersion {
    /// Converts a raw `i32` header field into a [`FormatVersion`].
    #[must_use]
    pub const fn from_i32(v: i32) -> Option<Self> {
        match v {
            1 => Some(Self::V1),
            2 => Some(Self::V2),
            3 => Some(Self::V3),
            4 => Some(Self::V4),
            5 => Some(Self::V5),
            6 => Some(Self::V6),
            7 => Some(Self::V7),
            8 => Some(Self::V8),
            9 => Some(Self::V9),
            _ => None,
        }
    }

    /// Returns the numeric format version (`1..=9`).
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    /// Returns the numeric format version as `u32`.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Error produced by [`compile_cip`], [`decompile_cip`], or [`inspect_cip`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BinaryError {
    /// The policy uses an unverified construct; caller must use the OS converter (#84).
    UnsupportedForRustCompiler {
        /// Construct name.
        feature: &'static str,
        /// Explanation.
        reason: String,
    },
    /// Input ended unexpectedly.
    Truncated,
    /// Input exceeded size or item-count safety limits.
    LimitExceeded(&'static str),
    /// Unsupported or invalid header `FormatVersion`.
    UnsupportedFormatVersion(i32),
    /// Invalid `HeaderLength` (expected `0x40`).
    InvalidHeaderLength(i32),
    /// Invalid UTF-16LE string or non-zero string terminator.
    InvalidString(String),
    /// Cross-reference index out of range or unresolved ID.
    IndexOutOfRange(String),
    /// Unexpected or mismatched tagged extension section number.
    InvalidTag {
        /// Expected tag number.
        expected: u32,
        /// Actual tag number found.
        found: u32,
    },
    /// Invalid enum discriminant or field value.
    InvalidValue(String),
    /// Malformed PKCS#7 SignedData envelope.
    Pkcs7(String),
}

impl fmt::Display for BinaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedForRustCompiler { feature, reason } => {
                write!(
                    f,
                    "unsupported for pure-Rust compiler ({feature}): {reason}; use the OS build-host converter"
                )
            }
            Self::Truncated => f.write_str("unexpected end of binary policy"),
            Self::LimitExceeded(msg) => write!(f, "binary policy limit exceeded: {msg}"),
            Self::UnsupportedFormatVersion(v) => {
                write!(f, "unsupported binary policy format version {v}")
            }
            Self::InvalidHeaderLength(v) => {
                write!(f, "invalid header length 0x{v:x} (expected 0x40)")
            }
            Self::InvalidString(msg) => write!(f, "invalid UTF-16LE string: {msg}"),
            Self::IndexOutOfRange(msg) => write!(f, "index out of range: {msg}"),
            Self::InvalidTag { expected, found } => {
                write!(f, "expected section tag {expected}, found {found}")
            }
            Self::InvalidValue(msg) => write!(f, "invalid binary policy value: {msg}"),
            Self::Pkcs7(msg) => write!(f, "invalid PKCS#7 SignedData wrapper: {msg}"),
        }
    }
}

impl std::error::Error for BinaryError {}

/// Summary fingerprint of a compiled `.cip` / `.p7b` binary policy, used by
/// `pal native ci inspect` and agent drift detection (#84).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyFingerprint {
    /// Binary format version (`1..=9`).
    pub format_version: i32,
    /// `PolicyID` (multi-policy format) or `PolicyTypeID` (legacy single format).
    pub policy_id: Guid,
    /// `BasePolicyID` (equals `policy_id` for base and legacy single policies).
    pub base_policy_id: Guid,
    /// Header `PolicyTypeID` GUID.
    pub policy_type_id: Guid,
    /// Header `PlatformID` GUID.
    pub platform_id: Guid,
    /// Policy `VersionEx`.
    pub version: VersionEx,
    /// Raw 32-bit `OptionFlags` header word.
    pub option_flags: u32,
    /// Decoded rule options (including any `RuleOption::Unknown(bit)`).
    pub options: Vec<RuleOption>,
    /// Whether bit 30 (`0x40000000`, built from supplementals) is set.
    pub from_supplementals: bool,
    /// Decoded `HvciOptions` bitmask.
    pub hvci_options: HvciOptions,
    /// Number of EKUs.
    pub eku_count: usize,
    /// Number of FileRules.
    pub file_rule_count: usize,
    /// Number of Signers.
    pub signer_count: usize,
    /// Number of SigningScenarios.
    pub scenario_count: usize,
    /// Number of Secure Settings.
    pub setting_count: usize,
    /// Whether the input was wrapped in a PKCS#7 SignedData envelope.
    pub is_signed_envelope: bool,
    /// Lowercase SHA-256 hex digest of the raw (unwrapped) policy payload.
    pub raw_sha256: String,
}

/// Chooses the lowest [`FormatVersion`] that can encode all sections used by
/// `policy` (#84).
#[must_use]
pub fn select_format_version(policy: &CiPolicy) -> FormatVersion {
    if !policy.app_settings.is_empty() {
        return FormatVersion::V8;
    }
    if policy.file_rules.iter().any(|r| r.file_path.is_some()) {
        return FormatVersion::V7;
    }
    if policy.format == PolicyFormat::Multiple || !policy.supplemental_policy_signers.is_empty() {
        return FormatVersion::V6;
    }
    if policy
        .file_rules
        .iter()
        .any(|r| r.package_family_name.is_some() || r.package_version.is_some())
    {
        return FormatVersion::V5;
    }
    if policy.file_rules.iter().any(|r| {
        r.internal_name.is_some() || r.file_description.is_some() || r.product_name.is_some()
    }) {
        return FormatVersion::V4;
    }
    if policy
        .file_rules
        .iter()
        .any(|r| r.maximum_file_version.is_some() || r.app_ids.is_some())
        || policy.signers.iter().any(|s| s.sign_time_after.is_some())
    {
        return FormatVersion::V3;
    }
    FormatVersion::V2
}

/// Compiles a [`CiPolicy`] IR into a raw `.cip` binary payload using the
/// pure-Rust encoder (#84).
///
/// Refuses with [`BinaryError::UnsupportedForRustCompiler`] if the policy uses
/// unverified constructs (`AppIDTagging`, `AppIDTags`, unknown XML extensions,
/// or undocumented `FileRule` attributes such as `Type=`).
pub fn compile_cip(policy: &CiPolicy) -> Result<Vec<u8>, BinaryError> {
    let version = select_format_version(policy);
    compile_cip_with_version(policy, version)
}

/// Compiles a [`CiPolicy`] IR targeting an explicit [`FormatVersion`].
pub fn compile_cip_with_version(
    policy: &CiPolicy,
    version: FormatVersion,
) -> Result<Vec<u8>, BinaryError> {
    // Feature gating (#84)
    if policy.policy_type == PolicyType::AppIdTagging {
        return Err(BinaryError::UnsupportedForRustCompiler {
            feature: "AppIdTagging",
            reason: "AppID Tagging policies are not verified for the pure-Rust compiler".into(),
        });
    }
    if policy.scenarios.iter().any(|s| s.app_id_tags.is_some()) {
        return Err(BinaryError::UnsupportedForRustCompiler {
            feature: "AppIDTags",
            reason: "SigningScenario/AppIDTags binary layout is not verified".into(),
        });
    }
    if !policy.extensions.is_empty() {
        return Err(BinaryError::UnsupportedForRustCompiler {
            feature: "UnknownXmlExtensions",
            reason: "policy contains unknown top-level XML extensions".into(),
        });
    }
    for fr in &policy.file_rules {
        if !fr.extra_attrs.is_empty() {
            return Err(BinaryError::UnsupportedForRustCompiler {
                feature: "FileRuleExtraAttrs",
                reason: format!(
                    "FileRule `{}` carries unverified attributes ({:?})",
                    fr.id,
                    fr.extra_attrs.keys().collect::<Vec<_>>()
                ),
            });
        }
    }
    let min_needed = select_format_version(policy);
    if version < min_needed {
        return Err(BinaryError::InvalidValue(format!(
            "requested format version {} cannot encode sections requiring version {}",
            version.as_i32(),
            min_needed.as_i32()
        )));
    }

    // Build index lookup tables.
    let eku_idx: BTreeMap<&str, u32> = policy
        .ekus
        .iter()
        .enumerate()
        .map(|(i, e)| (e.id.as_str(), u32::try_from(i).unwrap_or(u32::MAX)))
        .collect();
    let mut file_rules: Vec<&FileRule> = policy.file_rules.iter().collect();
    file_rules.sort_by(|a, b| os_rule_order(a, b));
    let rule_idx: BTreeMap<&str, u32> = file_rules
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id.as_str(), u32::try_from(i).unwrap_or(u32::MAX)))
        .collect();
    let signer_idx: BTreeMap<&str, u32> = policy
        .signers
        .iter()
        .enumerate()
        .map(|(i, s)| (s.id.as_str(), u32::try_from(i).unwrap_or(u32::MAX)))
        .collect();
    let scenario_idx: BTreeMap<&str, u32> = policy
        .scenarios
        .iter()
        .enumerate()
        .map(|(i, s)| (s.id.as_str(), u32::try_from(i).unwrap_or(u32::MAX)))
        .collect();
    let macros_map: BTreeMap<&str, &str> = policy
        .macros
        .iter()
        .map(|m| (m.id.as_str(), m.value.as_str()))
        .collect();

    let mut w = ByteWriter::new();

    // 0x44-byte header
    w.write_i32(version.as_i32());
    w.write_guid(policy.effective_policy_type_id());
    w.write_guid(policy.platform_id);
    w.write_u32(options_to_header_flags(&policy.options));
    w.write_u32(to_u32_len(policy.ekus.len())?);
    w.write_u32(to_u32_len(policy.file_rules.len())?);
    w.write_u32(to_u32_len(policy.signers.len())?);
    w.write_u32(to_u32_len(policy.scenarios.len())?);
    w.write_version_ex(policy.version);
    w.write_i32(CIP_HEADER_LENGTH);
    debug_assert_eq!(w.buf.len(), CIP_HEADER_TOTAL_BYTES);

    // EKUs
    for eku in &policy.ekus {
        let bytes = hex_decode(&eku.value_hex)
            .map_err(|e| BinaryError::InvalidValue(format!("EKU `{}`: {e}", eku.id)))?;
        w.write_blob_padded(&bytes)?;
    }

    // FileRules
    for fr in &file_rules {
        w.write_i32(fr.kind.binary_type());
        w.write_string_utf16_padded(fr.file_name.as_deref().unwrap_or(""))?;
        w.write_version_ex(binary_minimum_version(fr));
        let hash_bytes = match &fr.hash {
            Some(h) if !h.is_empty() => hex_decode(h).map_err(|e| {
                BinaryError::InvalidValue(format!("FileRule `{}` Hash: {e}", fr.id))
            })?,
            _ => Vec::new(),
        };
        w.write_blob_padded(&hash_bytes)?;
    }

    // Signers
    for s in &policy.signers {
        match &s.cert_root {
            CertRoot::Tbs(h) => {
                w.write_i32(0);
                let bytes = hex_decode(h).map_err(|e| {
                    BinaryError::InvalidValue(format!("Signer `{}` CertRoot TBS: {e}", s.id))
                })?;
                w.write_blob_padded(&bytes)?;
            }
            CertRoot::Wellknown(wk) => {
                w.write_i32(1);
                w.write_u32(u32::from(*wk));
            }
        }
        let eku_indices = resolve_indices(&s.cert_ekus, &eku_idx, "CertEKU")?;
        w.write_index_list(&eku_indices)?;
        w.write_string_utf16_padded(s.cert_issuer.as_deref().unwrap_or(""))?;
        w.write_string_utf16_padded(s.cert_publisher.as_deref().unwrap_or(""))?;
        w.write_string_utf16_padded(s.cert_oem_id.as_deref().unwrap_or(""))?;
        let fa_indices = resolve_rule_indices(&s.file_attrib_refs, &rule_idx, "FileAttribRef")?;
        w.write_index_list(&fa_indices)?;
    }

    // UpdatePolicySigners & CiSigners
    let ups = resolve_indices(
        &policy.update_policy_signers,
        &signer_idx,
        "UpdatePolicySigner",
    )?;
    w.write_index_list(&ups)?;
    let cis = resolve_indices(&policy.ci_signers, &signer_idx, "CiSigner")?;
    w.write_index_list(&cis)?;

    // Scenarios
    for sc in &policy.scenarios {
        w.write_u32(sc.value);
        let inherited =
            resolve_indices(&sc.inherited_scenarios, &scenario_idx, "InheritedScenario")?;
        w.write_index_list(&inherited)?;
        w.write_u32(sc.minimum_hash_algorithm.unwrap_or(MIN_HASH_ALG_NONE));
        for set in [
            &sc.product_signers,
            &sc.test_signers,
            &sc.test_signing_signers,
        ] {
            write_signer_set_bin(&mut w, set, &signer_idx, &rule_idx)?;
        }
    }

    // HvciOptions
    w.write_u32(policy.hvci_options.bits());

    // Secure settings (ASCII sorted)
    let mut sorted_settings = policy.settings.clone();
    sorted_settings.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    w.write_u32(to_u32_len(sorted_settings.len())?);
    for setting in &sorted_settings {
        w.write_string_utf16_padded(&setting.provider)?;
        w.write_string_utf16_padded(&setting.key)?;
        w.write_string_utf16_padded(&setting.value_name)?;
        match &setting.value {
            SettingValue::Boolean(b) => {
                w.write_u32(0);
                w.write_u32(u32::from(*b));
            }
            SettingValue::DWord(d) => {
                w.write_u32(1);
                w.write_u32(*d);
            }
            SettingValue::Binary(bytes) => {
                w.write_u32(2);
                w.write_blob_padded(bytes)?;
            }
            SettingValue::String(s) => {
                w.write_u32(3);
                w.write_string_utf16_padded(s)?;
            }
        }
    }

    // Tagged extension sections 3..=version
    if version >= FormatVersion::V3 {
        w.write_u32(3);
        for fr in &file_rules {
            w.write_version_ex(fr.maximum_file_version.unwrap_or(VersionEx::ZERO));
            let expanded_ids = expand_app_ids(fr.app_ids.as_deref(), &macros_map)?;
            w.write_u32(to_u32_len(expanded_ids.len())?);
            for app_id in expanded_ids {
                w.write_string_utf16_padded(&app_id)?;
            }
        }
        for s in &policy.signers {
            let ft = match &s.sign_time_after {
                Some(ts) => parse_rfc3339_to_filetime(ts).ok_or_else(|| {
                    BinaryError::InvalidValue(format!(
                        "Signer `{}` invalid SignTimeAfter `{ts}`",
                        s.id
                    ))
                })?,
                None => 0,
            };
            w.write_u64(ft);
        }
    }

    if version >= FormatVersion::V4 {
        w.write_u32(4);
        for fr in &file_rules {
            w.write_string_utf16_padded(fr.internal_name.as_deref().unwrap_or(""))?;
            w.write_string_utf16_padded(fr.file_description.as_deref().unwrap_or(""))?;
            w.write_string_utf16_padded(fr.product_name.as_deref().unwrap_or(""))?;
        }
    }

    if version >= FormatVersion::V5 {
        w.write_u32(5);
        for fr in &file_rules {
            w.write_string_utf16_padded(fr.package_family_name.as_deref().unwrap_or(""))?;
            w.write_version_ex(fr.package_version.unwrap_or(VersionEx::ZERO));
        }
    }

    if version >= FormatVersion::V6 {
        w.write_u32(6);
        w.write_guid(policy.policy_id);
        w.write_guid(policy.base_policy_id);
        let supps = resolve_indices(
            &policy.supplemental_policy_signers,
            &signer_idx,
            "SupplementalPolicySigner",
        )?;
        w.write_index_list(&supps)?;
    }

    if version >= FormatVersion::V7 {
        w.write_u32(7);
        for fr in &file_rules {
            w.write_string_utf16_padded(fr.file_path.as_deref().unwrap_or(""))?;
        }
    }

    if version >= FormatVersion::V8 {
        w.write_u32(8);
        // Group AppSettings by AppManifest deterministically.
        let mut by_manifest: BTreeMap<&str, Vec<&AppSetting>> = BTreeMap::new();
        for app in &policy.app_settings {
            by_manifest
                .entry(app.app_manifest.as_str())
                .or_default()
                .push(app);
        }
        w.write_u32(to_u32_len(by_manifest.len())?);
        for (manifest, settings) in by_manifest {
            w.write_string_utf16_padded(manifest)?;
            w.write_u32(to_u32_len(settings.len())?);
            for s in settings {
                w.write_string_utf16_padded(&s.name)?;
                w.write_u32(to_u32_len(s.values.len())?);
                for val in &s.values {
                    w.write_string_utf16_padded(val)?;
                }
            }
        }
    }

    if version >= FormatVersion::V9 {
        w.write_u32(9);
        w.write_u32(0);
    }

    // Terminator tag = FormatVersion + 1
    w.write_u32(version.as_u32() + 1);
    Ok(w.buf)
}

/// The order the OS converter writes file rules in: denies, allows, then file
/// attributes, and within each the hash rules first, sorted by hash. Code
/// integrity looks rules up in this order, so a policy written in another may
/// load and still miss some of its rules.
fn os_rule_order(a: &FileRule, b: &FileRule) -> std::cmp::Ordering {
    /// Rules with the attribute first, sorted by it.
    fn present_first(a: Option<&str>, b: Option<&str>) -> std::cmp::Ordering {
        let key = |v: Option<&str>| {
            let v = v.unwrap_or("").to_lowercase();
            (v.is_empty(), v)
        };
        key(a).cmp(&key(b))
    }
    let name = |r: &FileRule| r.file_name.as_deref().unwrap_or("").to_lowercase();
    a.kind
        .binary_type()
        .cmp(&b.kind.binary_type())
        .then_with(|| name(a).cmp(&name(b)))
        .then_with(|| present_first(a.hash.as_deref(), b.hash.as_deref()))
        .then_with(|| present_first(a.file_path.as_deref(), b.file_path.as_deref()))
        .then_with(|| {
            present_first(
                a.package_family_name.as_deref(),
                b.package_family_name.as_deref(),
            )
        })
        .then_with(|| present_first(a.product_name.as_deref(), b.product_name.as_deref()))
        .then_with(|| present_first(a.file_description.as_deref(), b.file_description.as_deref()))
        .then_with(|| present_first(a.internal_name.as_deref(), b.internal_name.as_deref()))
}

/// The minimum version written for `rule`. A deny with only a minimum covers
/// versions up to it, so one with no version at all covers every version only
/// if it is written as the highest.
fn binary_minimum_version(rule: &FileRule) -> VersionEx {
    let open_deny = rule.kind == FileRuleKind::Deny && rule.maximum_file_version.is_none();
    rule.minimum_file_version.unwrap_or(if open_deny {
        VersionEx::MAX
    } else {
        VersionEx::ZERO
    })
}

/// Decompiles a raw `.cip` or PKCS#7-signed `.p7b` / `.cip` binary into a
/// [`CiPolicy`] IR with deterministic synthetic IDs (#84).
pub fn decompile_cip(bytes: &[u8]) -> Result<CiPolicy, BinaryError> {
    let (policy, _) = decompile_with_fingerprint(bytes)?;
    Ok(policy)
}

/// Inspects a raw or PKCS#7-signed `.cip` / `.p7b` binary and returns its
/// [`PolicyFingerprint`] (#84).
pub fn inspect_cip(bytes: &[u8]) -> Result<PolicyFingerprint, BinaryError> {
    let (_, fp) = decompile_with_fingerprint(bytes)?;
    Ok(fp)
}

fn decompile_with_fingerprint(bytes: &[u8]) -> Result<(CiPolicy, PolicyFingerprint), BinaryError> {
    if bytes.len() > MAX_CIP_BYTES {
        return Err(BinaryError::LimitExceeded("binary policy exceeds 64 MiB"));
    }
    let (raw, is_signed_envelope) = unwrap_optional_pkcs7(bytes)?;
    let raw_sha256 = hex_encode_lower(&Sha256::digest(raw));

    let mut r = ByteReader::new(raw);

    // Header (0x44 bytes)
    let raw_ver = r.read_i32()?;
    let version =
        FormatVersion::from_i32(raw_ver).ok_or(BinaryError::UnsupportedFormatVersion(raw_ver))?;
    let policy_type_id = r.read_guid()?;
    let platform_id = r.read_guid()?;
    let option_flags = r.read_u32()?;
    let eku_count = r.read_count("EKUs")?;
    let file_rule_count = r.read_count("FileRules")?;
    let signer_count = r.read_count("Signers")?;
    let scenario_count = r.read_count("Scenarios")?;
    let policy_version = r.read_version_ex()?;
    let header_len = r.read_i32()?;
    if header_len != CIP_HEADER_LENGTH {
        return Err(BinaryError::InvalidHeaderLength(header_len));
    }

    let decoded_options = decode_header_flags(option_flags);
    let from_supplementals = header_flags_from_supplementals(option_flags);
    let options: BTreeSet<RuleOption> = decoded_options.iter().copied().collect();

    let mut ids = IdGenerator::new();

    // EKUs
    let mut ekus = Vec::with_capacity(eku_count.min(1024));
    for i in 0..eku_count {
        let blob = r.read_blob_padded()?;
        let hex_val = hex_encode_upper(&blob);
        let id = ids.eku_id(&format!("bin:{i}:{hex_val}"));
        ekus.push(Eku {
            id,
            friendly_name: None,
            value_hex: hex_val,
            comment: None,
            origin: Origin::Manual,
            backref: None,
        });
    }

    // FileRules
    let mut file_rules = Vec::with_capacity(file_rule_count.min(1024));
    for i in 0..file_rule_count {
        let kind_raw = r.read_i32()?;
        let kind = FileRuleKind::from_binary_type(kind_raw).ok_or_else(|| {
            BinaryError::InvalidValue(format!("unknown FileRule type {kind_raw}"))
        })?;
        let file_name = r.read_string_utf16_padded()?;
        let min_ver = r.read_version_ex()?;
        let hash_blob = r.read_blob_padded()?;
        let hash = (!hash_blob.is_empty()).then(|| hex_encode_upper(&hash_blob));
        let key = format!(
            "bin:{i}:{}:{file_name}:{min_ver}:{:?}",
            kind.xml_tag(),
            hash
        );
        let id = match kind {
            FileRuleKind::Allow => ids.allow_id(&key),
            FileRuleKind::Deny => ids.deny_id(&key),
            FileRuleKind::FileAttrib => ids.file_attrib_id(&key),
        };
        let mut fr = FileRule::new(id, kind);
        fr.origin = Origin::Manual;
        if !file_name.is_empty() {
            fr.file_name = Some(file_name);
        }
        if min_ver != VersionEx::ZERO {
            fr.minimum_file_version = Some(min_ver);
        }
        fr.hash = hash;
        file_rules.push(fr);
    }

    // Signers
    let mut signers = Vec::with_capacity(signer_count.min(1024));
    for i in 0..signer_count {
        let root_type = r.read_i32()?;
        let cert_root = match root_type {
            0 => {
                let tbs = r.read_blob_padded()?;
                CertRoot::Tbs(hex_encode_upper(&tbs))
            }
            1 => {
                let wk = r.read_u32()?;
                let wk_u8 = u8::try_from(wk).map_err(|_| {
                    BinaryError::InvalidValue(format!("Wellknown CertRoot {wk} exceeds u8"))
                })?;
                CertRoot::Wellknown(wk_u8)
            }
            other => {
                return Err(BinaryError::InvalidValue(format!(
                    "unknown Signer rootType {other}"
                )));
            }
        };
        let eku_idxs = r.read_index_list()?;
        let mut cert_ekus = Vec::with_capacity(eku_idxs.len());
        for idx in eku_idxs {
            let e = ekus.get(idx as usize).ok_or_else(|| {
                BinaryError::IndexOutOfRange(format!("Signer[{i}] EKU index {idx}"))
            })?;
            cert_ekus.push(e.id.clone());
        }
        let issuer = r.read_string_utf16_padded()?;
        let publisher = r.read_string_utf16_padded()?;
        let oem_id = r.read_string_utf16_padded()?;
        let fa_idxs = r.read_index_list()?;
        let mut file_attrib_refs = Vec::with_capacity(fa_idxs.len());
        for idx in fa_idxs {
            let fr = file_rules.get(idx as usize).ok_or_else(|| {
                BinaryError::IndexOutOfRange(format!("Signer[{i}] FileAttrib index {idx}"))
            })?;
            file_attrib_refs.push(fr.id.clone());
        }
        let id = ids.signer_id(&format!("bin:{i}:{cert_root:?}:{issuer}:{publisher}"));
        let display_name = if !issuer.is_empty() {
            issuer.clone()
        } else if !publisher.is_empty() {
            publisher.clone()
        } else {
            format!("Signer_{i}")
        };
        signers.push(Signer {
            id,
            name: display_name,
            sign_time_after: None,
            cert_root,
            cert_ekus,
            cert_issuer: (!issuer.is_empty()).then_some(issuer),
            cert_publisher: (!publisher.is_empty()).then_some(publisher),
            cert_oem_id: (!oem_id.is_empty()).then_some(oem_id),
            file_attrib_refs,
            comment: None,
            origin: Origin::Manual,
            backref: None,
        });
    }

    let ups_idxs = r.read_index_list()?;
    let update_policy_signers = map_signer_indices(&ups_idxs, &signers, "UpdatePolicySigners")?;
    let cis_idxs = r.read_index_list()?;
    let ci_signers = map_signer_indices(&cis_idxs, &signers, "CiSigners")?;

    // Scenarios
    let mut raw_scenarios = Vec::with_capacity(scenario_count.min(64));
    for i in 0..scenario_count {
        let value = r.read_u32()?;
        let inherited_idxs = r.read_index_list()?;
        let min_alg = r.read_u32()?;
        let product_signers = read_signer_set_bin(&mut r, &signers, &file_rules)?;
        let test_signers = read_signer_set_bin(&mut r, &signers, &file_rules)?;
        let test_signing_signers = read_signer_set_bin(&mut r, &signers, &file_rules)?;
        let id = match value {
            131 => format!("ID_SIGNINGSCENARIO_DRIVERS_{}", i + 1),
            12 => format!("ID_SIGNINGSCENARIO_USER_{}", i + 1),
            other => format!("ID_SIGNINGSCENARIO_{other}_{}", i + 1),
        };
        raw_scenarios.push((
            SigningScenario {
                value,
                id,
                friendly_name: None,
                minimum_hash_algorithm: (min_alg != MIN_HASH_ALG_NONE).then_some(min_alg),
                inherited_scenarios: Vec::new(),
                product_signers,
                test_signers,
                test_signing_signers,
                app_id_tags: None,
                comment: None,
                origin: Origin::Manual,
            },
            inherited_idxs,
        ));
    }
    let sc_ids: Vec<String> = raw_scenarios.iter().map(|(s, _)| s.id.clone()).collect();
    let mut scenarios = Vec::with_capacity(raw_scenarios.len());
    for (mut sc, inherited_idxs) in raw_scenarios {
        for idx in inherited_idxs {
            let target = sc_ids.get(idx as usize).ok_or_else(|| {
                BinaryError::IndexOutOfRange(format!("InheritedScenario index {idx}"))
            })?;
            sc.inherited_scenarios.push(target.clone());
        }
        scenarios.push(sc);
    }

    // HvciOptions
    let hvci_options = HvciOptions::from_bits_retain(r.read_u32()?);

    // Secure settings
    let setting_count = r.read_count("Settings")?;
    let mut settings = Vec::with_capacity(setting_count.min(1024));
    for _ in 0..setting_count {
        let provider = r.read_string_utf16_padded()?;
        let key = r.read_string_utf16_padded()?;
        let value_name = r.read_string_utf16_padded()?;
        let val_type = r.read_u32()?;
        let value = match val_type {
            0 => SettingValue::Boolean(r.read_u32()? != 0),
            1 => SettingValue::DWord(r.read_u32()?),
            2 => SettingValue::Binary(r.read_blob_padded()?),
            3 => SettingValue::String(r.read_string_utf16_padded()?),
            other => {
                return Err(BinaryError::InvalidValue(format!(
                    "unknown Setting value type {other}"
                )));
            }
        };
        settings.push(Setting {
            provider,
            key,
            value_name,
            value,
            comment: None,
            origin: Origin::Manual,
        });
    }

    let mut policy_id = policy_type_id;
    let mut base_policy_id = policy_type_id;
    let mut format = PolicyFormat::SingleLegacy;
    let mut legacy_policy_type_id = Some(policy_type_id);
    let mut supplemental_policy_signers = Vec::new();
    let mut app_settings = Vec::new();
    let mut opaque_bin_sections = Vec::new();

    // Tagged extension sections
    if version >= FormatVersion::V3 {
        let tag = r.read_u32()?;
        if tag != 3 {
            return Err(BinaryError::InvalidTag {
                expected: 3,
                found: tag,
            });
        }
        for fr in &mut file_rules {
            let max_ver = r.read_version_ex()?;
            if max_ver != VersionEx::ZERO {
                fr.maximum_file_version = Some(max_ver);
            }
            let app_count = r.read_count("AppIDs")?;
            let mut apps = Vec::with_capacity(app_count.min(64));
            for _ in 0..app_count {
                apps.push(r.read_string_utf16_padded()?);
            }
            if !apps.is_empty() {
                fr.app_ids = Some(apps.join(","));
            }
        }
        for s in &mut signers {
            let ft = r.read_u64()?;
            if ft != 0 {
                s.sign_time_after = filetime_to_rfc3339(ft);
            }
        }
    }

    if version >= FormatVersion::V4 {
        let tag = r.read_u32()?;
        if tag != 4 {
            return Err(BinaryError::InvalidTag {
                expected: 4,
                found: tag,
            });
        }
        for fr in &mut file_rules {
            let internal = r.read_string_utf16_padded()?;
            let desc = r.read_string_utf16_padded()?;
            let prod = r.read_string_utf16_padded()?;
            if !internal.is_empty() {
                fr.internal_name = Some(internal);
            }
            if !desc.is_empty() {
                fr.file_description = Some(desc);
            }
            if !prod.is_empty() {
                fr.product_name = Some(prod);
            }
        }
    }

    if version >= FormatVersion::V5 {
        let tag = r.read_u32()?;
        if tag != 5 {
            return Err(BinaryError::InvalidTag {
                expected: 5,
                found: tag,
            });
        }
        for fr in &mut file_rules {
            let pfn = r.read_string_utf16_padded()?;
            let pver = r.read_version_ex()?;
            if !pfn.is_empty() {
                fr.package_family_name = Some(pfn);
            }
            if pver != VersionEx::ZERO {
                fr.package_version = Some(pver);
            }
        }
    }

    if version >= FormatVersion::V6 {
        let tag = r.read_u32()?;
        if tag != 6 {
            return Err(BinaryError::InvalidTag {
                expected: 6,
                found: tag,
            });
        }
        policy_id = r.read_guid()?;
        base_policy_id = r.read_guid()?;
        format = PolicyFormat::Multiple;
        legacy_policy_type_id = None;
        let supp_idxs = r.read_index_list()?;
        supplemental_policy_signers =
            map_signer_indices(&supp_idxs, &signers, "SupplementalPolicySigners")?;
    }

    if version >= FormatVersion::V7 {
        let tag = r.read_u32()?;
        if tag != 7 {
            return Err(BinaryError::InvalidTag {
                expected: 7,
                found: tag,
            });
        }
        for fr in &mut file_rules {
            let fp = r.read_string_utf16_padded()?;
            if !fp.is_empty() {
                fr.file_path = Some(fp);
            }
        }
    }

    if version >= FormatVersion::V8 {
        let tag = r.read_u32()?;
        if tag != 8 {
            return Err(BinaryError::InvalidTag {
                expected: 8,
                found: tag,
            });
        }
        let region_count = r.read_count("AppSettingRegions")?;
        let mut total_app_settings = 0_usize;
        let mut total_app_setting_bytes = 0_usize;
        for _ in 0..region_count {
            let manifest = r.read_string_utf16_padded()?;
            let s_count = r.read_count("AppSettings")?;
            for _ in 0..s_count {
                total_app_settings = total_app_settings
                    .checked_add(1)
                    .filter(|&n| n <= MAX_SECTION_ITEMS)
                    .ok_or(BinaryError::LimitExceeded("AppSettings"))?;
                let name = r.read_string_utf16_padded()?;
                let v_count = r.read_count("AppSettingValues")?;
                total_app_setting_bytes = total_app_setting_bytes
                    .checked_add(manifest.len())
                    .and_then(|n| n.checked_add(name.len()))
                    .filter(|&n| n <= MAX_APP_SETTINGS_BYTES)
                    .ok_or(BinaryError::LimitExceeded("AppSettings"))?;
                let mut values = Vec::with_capacity(v_count.min(64));
                for _ in 0..v_count {
                    let val = r.read_string_utf16_padded()?;
                    total_app_setting_bytes = total_app_setting_bytes
                        .checked_add(val.len())
                        .filter(|&n| n <= MAX_APP_SETTINGS_BYTES)
                        .ok_or(BinaryError::LimitExceeded("AppSettings"))?;
                    values.push(val);
                }
                app_settings.push(AppSetting {
                    app_manifest: manifest.clone(),
                    name,
                    values,
                });
            }
        }
    }

    // Version 9's section is only understood while it is empty. One with
    // entries is kept, unread, with what follows it.
    let mut read_to_end = false;
    if version >= FormatVersion::V9 {
        let tag = r.read_u32()?;
        if tag != 9 {
            return Err(BinaryError::InvalidTag {
                expected: 9,
                found: tag,
            });
        }
        let rest = r.rest();
        if r.read_count("Version9Entries")? > 0 {
            opaque_bin_sections.push(OpaqueBinarySection {
                tag,
                bytes: rest.to_vec(),
            });
            read_to_end = true;
        }
    }

    // Terminator tag or opaque trailing section preservation
    let expected_end = version.as_u32() + 1;
    if !read_to_end && r.remaining() >= 4 {
        let end_tag = r.read_u32()?;
        if end_tag != expected_end {
            // Preserve unknown trailing section as opaque bytes rather than crashing.
            let trailing = r.rest().to_vec();
            opaque_bin_sections.push(OpaqueBinarySection {
                tag: end_tag,
                bytes: trailing,
            });
        }
    }

    let friendly_name = settings
        .iter()
        .find(|s| s.provider == "PolicyInfo" && s.key == "Information" && s.value_name == "Name")
        .and_then(|s| match &s.value {
            SettingValue::String(v) => Some(v.clone()),
            _ => None,
        })
        .unwrap_or_default();

    let policy_type = if format == PolicyFormat::Multiple && policy_id != base_policy_id {
        PolicyType::Supplemental
    } else {
        PolicyType::Base
    };

    let fingerprint = PolicyFingerprint {
        format_version: version.as_i32(),
        policy_id,
        base_policy_id,
        policy_type_id,
        platform_id,
        version: policy_version,
        option_flags,
        options: decoded_options,
        from_supplementals,
        hvci_options,
        eku_count: ekus.len(),
        file_rule_count: file_rules.len(),
        signer_count: signers.len(),
        scenario_count: scenarios.len(),
        setting_count: settings.len(),
        is_signed_envelope,
        raw_sha256,
    };

    let policy = CiPolicy {
        policy_type,
        format,
        friendly_name,
        policy_id,
        base_policy_id,
        legacy_policy_type_id: if format == PolicyFormat::SingleLegacy {
            legacy_policy_type_id.or(Some(LEGACY_ENTERPRISE_POLICY_TYPE_ID))
        } else {
            None
        },
        platform_id,
        version: policy_version,
        options,
        ekus,
        file_rules,
        signers,
        scenarios,
        update_policy_signers,
        supplemental_policy_signers,
        ci_signers,
        hvci_options,
        settings,
        macros: Vec::new(),
        app_settings,
        comment: None,
        origin: Origin::Manual,
        extensions: Vec::new(),
        opaque_bin_sections,
    };

    Ok((policy, fingerprint))
}

// ---------------------------------------------------------------------------
// ByteWriter & ByteReader helpers
// ---------------------------------------------------------------------------

struct ByteWriter {
    buf: Vec<u8>,
}

impl ByteWriter {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_guid(&mut self, g: Guid) {
        self.buf.extend_from_slice(&g.to_le_bytes());
    }

    fn write_version_ex(&mut self, v: VersionEx) {
        self.buf.extend_from_slice(&v.to_cip_bytes());
    }

    fn write_pad4(&mut self, len: usize) {
        let rem = len % 4;
        if rem != 0 {
            for _ in 0..(4 - rem) {
                self.buf.push(0);
            }
        }
    }

    fn write_string_utf16_padded(&mut self, s: &str) -> Result<(), BinaryError> {
        // The terminator follows an empty string too: the OS refuses a policy
        // without it.
        if s.is_empty() {
            self.write_u32(0);
            self.write_u32(0);
            return Ok(());
        }
        let units: Vec<u16> = s.encode_utf16().collect();
        let byte_len = units.len().saturating_mul(2);
        if byte_len > MAX_FIELD_BYTES {
            return Err(BinaryError::LimitExceeded("UTF-16 string exceeds 4 MiB"));
        }
        self.write_u32(to_u32_len(byte_len)?);
        for u in units {
            self.buf.extend_from_slice(&u.to_le_bytes());
        }
        self.write_pad4(byte_len);
        self.write_u32(0);
        Ok(())
    }

    fn write_blob_padded(&mut self, bytes: &[u8]) -> Result<(), BinaryError> {
        if bytes.len() > MAX_FIELD_BYTES {
            return Err(BinaryError::LimitExceeded("blob exceeds 4 MiB"));
        }
        self.write_u32(to_u32_len(bytes.len())?);
        self.buf.extend_from_slice(bytes);
        self.write_pad4(bytes.len());
        Ok(())
    }

    fn write_index_list(&mut self, indices: &[u32]) -> Result<(), BinaryError> {
        self.write_u32(to_u32_len(indices.len())?);
        for &idx in indices {
            self.write_u32(idx);
        }
        Ok(())
    }
}

struct ByteReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn rest(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], BinaryError> {
        let end = self.pos.checked_add(n).ok_or(BinaryError::Truncated)?;
        if end > self.data.len() {
            return Err(BinaryError::Truncated);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u32(&mut self) -> Result<u32, BinaryError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i32(&mut self) -> Result<i32, BinaryError> {
        let b = self.read_bytes(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, BinaryError> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_guid(&mut self) -> Result<Guid, BinaryError> {
        let b = self.read_bytes(16)?;
        let mut arr = [0u8; 16];
        arr.copy_from_slice(b);
        Ok(Guid::from_le_bytes(arr))
    }

    fn read_version_ex(&mut self) -> Result<VersionEx, BinaryError> {
        let b = self.read_bytes(8)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(b);
        Ok(VersionEx::from_cip_bytes(arr))
    }

    fn read_count(&mut self, label: &'static str) -> Result<usize, BinaryError> {
        let n = self.read_u32()? as usize;
        if n > MAX_SECTION_ITEMS {
            return Err(BinaryError::LimitExceeded(label));
        }
        Ok(n)
    }

    fn skip_pad4(&mut self, len: usize) -> Result<(), BinaryError> {
        let rem = len % 4;
        if rem != 0 {
            let _ = self.read_bytes(4 - rem)?;
        }
        Ok(())
    }

    fn read_string_utf16_padded(&mut self) -> Result<String, BinaryError> {
        let byte_len = self.read_u32()? as usize;
        if byte_len == 0 {
            let _ = self.read_u32()?;
            return Ok(String::new());
        }
        if byte_len > MAX_FIELD_BYTES {
            return Err(BinaryError::LimitExceeded("UTF-16 string exceeds 4 MiB"));
        }
        if !byte_len.is_multiple_of(2) {
            return Err(BinaryError::InvalidString(
                "UTF-16LE byte length must be even".into(),
            ));
        }
        let raw = self.read_bytes(byte_len)?;
        self.skip_pad4(byte_len)?;
        let term = self.read_u32()?;
        if term != 0 {
            return Err(BinaryError::InvalidString(format!(
                "expected trailing 0 u32 terminator, got 0x{term:x}"
            )));
        }
        let units: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        String::from_utf16(&units)
            .map_err(|e| BinaryError::InvalidString(format!("invalid UTF-16LE: {e}")))
    }

    fn read_blob_padded(&mut self) -> Result<Vec<u8>, BinaryError> {
        let len = self.read_u32()? as usize;
        if len > MAX_FIELD_BYTES {
            return Err(BinaryError::LimitExceeded("blob exceeds 4 MiB"));
        }
        let raw = self.read_bytes(len)?.to_vec();
        self.skip_pad4(len)?;
        Ok(raw)
    }

    fn read_index_list(&mut self) -> Result<Vec<u32>, BinaryError> {
        let count = self.read_count("IndexList")?;
        let mut out = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            out.push(self.read_u32()?);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// SignerSet, index resolution, macro expansion, FILETIME, and PKCS#7 unwrap
// ---------------------------------------------------------------------------

fn to_u32_len(n: usize) -> Result<u32, BinaryError> {
    u32::try_from(n).map_err(|_| BinaryError::LimitExceeded("section length exceeds u32::MAX"))
}

fn resolve_indices(
    ids: &[String],
    table: &BTreeMap<&str, u32>,
    kind: &str,
) -> Result<Vec<u32>, BinaryError> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let &idx = table
            .get(id.as_str())
            .ok_or_else(|| BinaryError::IndexOutOfRange(format!("{kind} `{id}` not found")))?;
        out.push(idx);
    }
    Ok(out)
}

/// The indices of file rules, ascending, as the OS converter writes them.
fn resolve_rule_indices(
    ids: &[String],
    table: &BTreeMap<&str, u32>,
    kind: &str,
) -> Result<Vec<u32>, BinaryError> {
    let mut out = resolve_indices(ids, table, kind)?;
    out.sort_unstable();
    Ok(out)
}

fn map_signer_indices(
    indices: &[u32],
    signers: &[Signer],
    kind: &str,
) -> Result<Vec<String>, BinaryError> {
    let mut out = Vec::with_capacity(indices.len());
    for &idx in indices {
        let s = signers
            .get(idx as usize)
            .ok_or_else(|| BinaryError::IndexOutOfRange(format!("{kind} index {idx}")))?;
        out.push(s.id.clone());
    }
    Ok(out)
}

fn write_signer_set_bin(
    w: &mut ByteWriter,
    set: &SignerSet,
    signer_idx: &BTreeMap<&str, u32>,
    rule_idx: &BTreeMap<&str, u32>,
) -> Result<(), BinaryError> {
    w.write_u32(to_u32_len(set.allowed_signers.len())?);
    for a in &set.allowed_signers {
        let &sid = signer_idx.get(a.signer_id.as_str()).ok_or_else(|| {
            BinaryError::IndexOutOfRange(format!("AllowedSigner `{}`", a.signer_id))
        })?;
        w.write_u32(sid);
        let exs = resolve_rule_indices(&a.except_deny_rules, rule_idx, "ExceptDenyRule")?;
        w.write_index_list(&exs)?;
    }

    w.write_u32(to_u32_len(set.denied_signers.len())?);
    for d in &set.denied_signers {
        let &sid = signer_idx.get(d.signer_id.as_str()).ok_or_else(|| {
            BinaryError::IndexOutOfRange(format!("DeniedSigner `{}`", d.signer_id))
        })?;
        w.write_u32(sid);
        let exs = resolve_rule_indices(&d.except_allow_rules, rule_idx, "ExceptAllowRule")?;
        w.write_index_list(&exs)?;
    }

    let frs = resolve_rule_indices(&set.file_rules_ref, rule_idx, "FileRuleRef")?;
    w.write_index_list(&frs)?;
    Ok(())
}

fn read_signer_set_bin(
    r: &mut ByteReader<'_>,
    signers: &[Signer],
    file_rules: &[FileRule],
) -> Result<SignerSet, BinaryError> {
    let allowed_count = r.read_count("AllowedSigners")?;
    let mut allowed_signers = Vec::with_capacity(allowed_count.min(256));
    for _ in 0..allowed_count {
        let sidx = r.read_u32()?;
        let signer = signers
            .get(sidx as usize)
            .ok_or_else(|| BinaryError::IndexOutOfRange(format!("AllowedSigner index {sidx}")))?;
        let ex_idxs = r.read_index_list()?;
        let mut except_deny_rules = Vec::with_capacity(ex_idxs.len());
        for idx in ex_idxs {
            let fr = file_rules.get(idx as usize).ok_or_else(|| {
                BinaryError::IndexOutOfRange(format!("ExceptDenyRule index {idx}"))
            })?;
            except_deny_rules.push(fr.id.clone());
        }
        allowed_signers.push(AllowedSigner {
            signer_id: signer.id.clone(),
            except_deny_rules,
        });
    }

    let denied_count = r.read_count("DeniedSigners")?;
    let mut denied_signers = Vec::with_capacity(denied_count.min(256));
    for _ in 0..denied_count {
        let sidx = r.read_u32()?;
        let signer = signers
            .get(sidx as usize)
            .ok_or_else(|| BinaryError::IndexOutOfRange(format!("DeniedSigner index {sidx}")))?;
        let ex_idxs = r.read_index_list()?;
        let mut except_allow_rules = Vec::with_capacity(ex_idxs.len());
        for idx in ex_idxs {
            let fr = file_rules.get(idx as usize).ok_or_else(|| {
                BinaryError::IndexOutOfRange(format!("ExceptAllowRule index {idx}"))
            })?;
            except_allow_rules.push(fr.id.clone());
        }
        denied_signers.push(DeniedSigner {
            signer_id: signer.id.clone(),
            except_allow_rules,
        });
    }

    let fr_idxs = r.read_index_list()?;
    let mut file_rules_ref = Vec::with_capacity(fr_idxs.len());
    for idx in fr_idxs {
        let fr = file_rules
            .get(idx as usize)
            .ok_or_else(|| BinaryError::IndexOutOfRange(format!("FileRuleRef index {idx}")))?;
        file_rules_ref.push(fr.id.clone());
    }

    Ok(SignerSet {
        allowed_signers,
        denied_signers,
        file_rules_ref,
    })
}

/// Expands `$(MacroId)` references in a single left-to-right pass and caps
/// each expanded AppID at [`MAX_FIELD_BYTES`].
///
/// A macro whose value refers to another macro is an error: expanding it again
/// allows exponential growth, and leaving it would write an AppID that matches
/// nothing into a policy that looks valid.
fn expand_app_ids(
    app_ids: Option<&str>,
    macros: &BTreeMap<&str, &str>,
) -> Result<Vec<String>, BinaryError> {
    let Some(raw) = app_ids else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let mut expanded = String::with_capacity(part.len().min(4096));
        let mut rest = part;
        while let Some(open) = rest.find("$(") {
            let prefix = &rest[..open];
            if expanded.len().saturating_add(prefix.len()) > MAX_FIELD_BYTES {
                return Err(BinaryError::LimitExceeded("AppIDs"));
            }
            expanded.push_str(prefix);
            let after_open = &rest[open + 2..];
            if let Some(close) = after_open.find(')') {
                let key = &after_open[..close];
                if let Some(&val) = macros.get(key) {
                    if val.contains("$(") {
                        return Err(BinaryError::InvalidValue(format!(
                            "macro `{key}` refers to another macro"
                        )));
                    }
                    if expanded.len().saturating_add(val.len()) > MAX_FIELD_BYTES {
                        return Err(BinaryError::LimitExceeded("AppIDs"));
                    }
                    expanded.push_str(val);
                } else {
                    let literal = &rest[open..open + 2 + close + 1];
                    if expanded.len().saturating_add(literal.len()) > MAX_FIELD_BYTES {
                        return Err(BinaryError::LimitExceeded("AppIDs"));
                    }
                    expanded.push_str(literal);
                }
                rest = &after_open[close + 1..];
            } else {
                if expanded.len().saturating_add(rest[open..].len()) > MAX_FIELD_BYTES {
                    return Err(BinaryError::LimitExceeded("AppIDs"));
                }
                expanded.push_str(&rest[open..]);
                rest = "";
                break;
            }
        }
        if !rest.is_empty() {
            if expanded.len().saturating_add(rest.len()) > MAX_FIELD_BYTES {
                return Err(BinaryError::LimitExceeded("AppIDs"));
            }
            expanded.push_str(rest);
        }
        out.push(expanded);
    }
    Ok(out)
}

fn parse_rfc3339_to_filetime(s: &str) -> Option<u64> {
    let body = s.strip_suffix('Z')?;
    let main = body.split('.').next()?;
    let b = main.as_bytes();
    if b.len() != 19
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = main[0..4].parse().ok()?;
    let month: u8 = main[5..7].parse().ok()?;
    let day: u8 = main[8..10].parse().ok()?;
    let hour: i64 = main[11..13].parse().ok()?;
    let min: i64 = main[14..16].parse().ok()?;
    let sec: i64 = main[17..19].parse().ok()?;
    if !(1..=12).contains(&month)
        || day < 1
        || day > palisade_core::time::days_in_month(year, month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=59).contains(&sec)
    {
        return None;
    }
    let days = palisade_core::time::days_from_civil(year, month, day);
    let unix_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?;
    let ticks_from_unix = i128::from(unix_secs) * i128::from(TICKS_PER_SECOND);
    let ft = i128::from(FILETIME_UNIX_EPOCH_TICKS).checked_add(ticks_from_unix)?;
    u64::try_from(ft).ok()
}

fn filetime_to_rfc3339(ft: u64) -> Option<String> {
    let ticks_from_unix = i128::from(ft) - i128::from(FILETIME_UNIX_EPOCH_TICKS);
    let unix_secs = i64::try_from(ticks_from_unix.div_euclid(i128::from(TICKS_PER_SECOND))).ok()?;
    let days = unix_secs.div_euclid(86_400);
    let sod = unix_secs.rem_euclid(86_400);
    let (y, m, d) = palisade_core::time::civil_from_days(days);
    Some(format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    ))
}

/// DER-encoded OID `1.2.840.113549.1.7.2` (`pkcs7-signedData`).
const OID_PKCS7_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];

/// Unwraps an optional DER PKCS#7 SignedData wrapper, returning
/// `(raw_cip_payload, was_signed_envelope)`.
fn unwrap_optional_pkcs7(input: &[u8]) -> Result<(&[u8], bool), BinaryError> {
    if input.first() != Some(&0x30) {
        return Ok((input, false));
    }
    // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT SignedData }
    let (content_info, _) = read_der_tlv(input, 0x30)?;
    let (oid_bytes, rest) = read_der_tlv(content_info, 0x06)?;
    if oid_bytes != OID_PKCS7_SIGNED_DATA {
        return Err(BinaryError::Pkcs7(
            "DER SEQUENCE does not carry pkcs7-signedData OID".into(),
        ));
    }
    let (explicit_0, _) = read_der_tlv(rest, 0xA0)?;
    // SignedData ::= SEQUENCE { version INTEGER, digestAlgorithms SET, encapContentInfo SEQUENCE, ... }
    let (signed_data, _) = read_der_tlv(explicit_0, 0x30)?;
    let (_, after_ver) = read_der_tlv(signed_data, 0x02)?;
    let (_, after_algs) = read_der_tlv(after_ver, 0x31)?;
    let (encap_info, _) = read_der_tlv(after_algs, 0x30)?;
    // EncapsulatedContentInfo ::= SEQUENCE { eContentType OID, eContent [0] EXPLICIT OCTET STRING }
    let (_, after_etype) = read_der_tlv(encap_info, 0x06)?;
    let (econtent_wrap, _) = read_der_tlv(after_etype, 0xA0)?;
    let (payload, _) = read_der_tlv(econtent_wrap, 0x04)?;
    Ok((payload, true))
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), BinaryError> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| BinaryError::Pkcs7("truncated DER TLV".into()))?;
    if tag != expected_tag {
        return Err(BinaryError::Pkcs7(format!(
            "expected DER tag 0x{expected_tag:02X}, found 0x{tag:02X}"
        )));
    }
    let (&first_len, rest) = rest
        .split_first()
        .ok_or_else(|| BinaryError::Pkcs7("truncated DER length".into()))?;
    let (len, body_and_tail) = if (first_len & 0x80) == 0 {
        (usize::from(first_len), rest)
    } else {
        let num_octets = usize::from(first_len & 0x7F);
        if num_octets == 0 || num_octets > 4 || rest.len() < num_octets {
            return Err(BinaryError::Pkcs7(
                "unsupported or truncated DER length".into(),
            ));
        }
        let mut val = 0_usize;
        for &b in &rest[..num_octets] {
            val = (val << 8) | usize::from(b);
        }
        (val, &rest[num_octets..])
    };
    if body_and_tail.len() < len {
        return Err(BinaryError::Pkcs7("DER value truncated".into()));
    }
    Ok((&body_and_tail[..len], &body_and_tail[len..]))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use crate::native::ci::ir::{AppIdTags, Macro, deterministic_guid};
    use crate::native::os_ids::POWERSHELL_APP_MANIFEST;

    use super::*;

    fn rich_policy(seed: &str) -> CiPolicy {
        let mut p = CiPolicy::new_base(deterministic_guid(seed), "Rich Binary Policy");
        p.version = VersionEx::new(10, 2, 300, 4);
        p.options.insert(RuleOption::EnabledUmci);
        p.options.insert(RuleOption::EnabledAuditMode);
        p.options.insert(RuleOption::EnabledUnsignedPolicy);
        p.options
            .insert(RuleOption::EnabledAllowSupplementalPolicies);
        p.hvci_options = HvciOptions::ENABLED | HvciOptions::STRICT;
        p.ekus.push(Eku {
            id: "ID_EKU_E_1".into(),
            friendly_name: Some("Cert Driver".into()),
            value_hex: "010A2B0601040182370A0305".into(),
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        p.macros.push(Macro {
            id: "M1".into(),
            value: "host.exe".into(),
        });
        let mut fa = FileRule::new("ID_FILEATTRIB_F_1", FileRuleKind::FileAttrib);
        fa.file_name = Some("app.dll".into());
        fa.internal_name = Some("app_internal".into());
        fa.file_description = Some("App Library".into());
        fa.product_name = Some("Acme Suite".into());
        fa.minimum_file_version = Some(VersionEx::new(1, 0, 0, 0));
        fa.maximum_file_version = Some(VersionEx::new(2, 0, 0, 0));
        fa.app_ids = Some("$(M1)".into());

        let mut allow = FileRule::new("ID_ALLOW_A_1", FileRuleKind::Allow);
        allow.hash = Some("11".repeat(32));
        allow.file_path = Some("%PROGRAMFILES%\\Acme\\*".into());
        allow.package_family_name = Some("Acme.App_123".into());
        allow.package_version = Some(VersionEx::new(3, 4, 5, 6));

        let mut deny = FileRule::new("ID_DENY_D_1", FileRuleKind::Deny);
        deny.file_name = Some("evil.exe".into());
        deny.minimum_file_version = Some(VersionEx::MAX);

        p.file_rules.extend([fa, allow, deny]);
        p.signers.push(Signer {
            id: "ID_SIGNER_S_1".into(),
            name: "Acme PCA".into(),
            sign_time_after: Some("2025-06-15T12:30:45Z".into()),
            cert_root: CertRoot::Tbs("AA".repeat(32)),
            cert_ekus: vec!["ID_EKU_E_1".into()],
            cert_issuer: Some("Acme Root".into()),
            cert_publisher: Some("Acme Publisher".into()),
            cert_oem_id: Some("OEM1".into()),
            file_attrib_refs: vec!["ID_FILEATTRIB_F_1".into()],
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        p.signers.push(Signer {
            id: "ID_SIGNER_S_2".into(),
            name: "Wellknown".into(),
            sign_time_after: None,
            cert_root: CertRoot::Wellknown(0x0C),
            cert_ekus: Vec::new(),
            cert_issuer: None,
            cert_publisher: None,
            cert_oem_id: None,
            file_attrib_refs: Vec::new(),
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        p.scenarios[1]
            .product_signers
            .allowed_signers
            .push(AllowedSigner {
                signer_id: "ID_SIGNER_S_1".into(),
                except_deny_rules: vec!["ID_DENY_D_1".into()],
            });
        p.scenarios[1]
            .product_signers
            .file_rules_ref
            .push("ID_ALLOW_A_1".into());
        p.update_policy_signers.push("ID_SIGNER_S_2".into());
        p.supplemental_policy_signers.push("ID_SIGNER_S_1".into());
        p.ci_signers.push("ID_SIGNER_S_1".into());
        p.upsert_setting(Setting {
            provider: "AllHostIds".into(),
            key: "AllKeys".into(),
            value_name: "EnterpriseDefinedClsId".into(),
            value: SettingValue::Boolean(true),
            comment: None,
            origin: Origin::Palisade,
        });
        p.upsert_setting(Setting {
            provider: "Custom".into(),
            key: "K".into(),
            value_name: "D".into(),
            value: SettingValue::DWord(42),
            comment: None,
            origin: Origin::Palisade,
        });
        p.upsert_setting(Setting {
            provider: "Custom".into(),
            key: "K".into(),
            value_name: "B".into(),
            value: SettingValue::Binary(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            comment: None,
            origin: Origin::Palisade,
        });
        p.app_settings.push(AppSetting {
            app_manifest: POWERSHELL_APP_MANIFEST.into(),
            name: "BlockScriptOnPolicyFailure".into(),
            values: vec!["true".into()],
        });
        p
    }

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if let Ok(len) = u8::try_from(body.len()) {
            if len < 128 {
                out.push(len);
            } else {
                out.push(0x81);
                out.push(len);
            }
        } else {
            let len = u16::try_from(body.len()).expect("test DER payload fits in u16");
            let [hi, lo] = len.to_be_bytes();
            out.push(0x82);
            out.push(hi);
            out.push(lo);
        }
        out.extend_from_slice(body);
        out
    }

    fn wrap_synthetic_pkcs7(payload: &[u8]) -> Vec<u8> {
        let econtent = der_tlv(0xA0, &der_tlv(0x04, payload));
        let mut encap_body = der_tlv(
            0x06,
            &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01],
        );
        encap_body.extend_from_slice(&econtent);
        let encap = der_tlv(0x30, &encap_body);
        let mut sd_body = der_tlv(0x02, &[1]);
        sd_body.extend_from_slice(&der_tlv(0x31, &[]));
        sd_body.extend_from_slice(&encap);
        let sd = der_tlv(0x30, &sd_body);
        let mut ci_body = der_tlv(0x06, OID_PKCS7_SIGNED_DATA);
        ci_body.extend_from_slice(&der_tlv(0xA0, &sd));
        der_tlv(0x30, &ci_body)
    }

    #[test]
    fn compile_decompile_and_inspect_roundtrip_v8_and_pkcs7() {
        let p = rich_policy("bin-v8");
        assert_eq!(select_format_version(&p), FormatVersion::V8);
        let raw = compile_cip(&p).unwrap();
        let (dec, fp) = decompile_with_fingerprint(&raw).unwrap();

        assert_eq!(fp.format_version, 8);
        assert_eq!(fp.policy_id, p.policy_id);
        assert_eq!(fp.base_policy_id, p.base_policy_id);
        assert_eq!(fp.version, p.version);
        assert_eq!(fp.hvci_options, p.hvci_options);
        assert!(!fp.is_signed_envelope);
        assert_eq!(dec.options, p.options);
        assert_eq!(dec.ekus.len(), p.ekus.len());
        assert_eq!(dec.file_rules.len(), p.file_rules.len());
        assert_eq!(dec.signers.len(), p.signers.len());
        // The binary holds them in the OS's order, not the policy's.
        let app_ids = dec.file_rules.iter().find_map(|r| r.app_ids.as_deref());
        assert_eq!(app_ids, Some("host.exe"));
        assert_eq!(
            dec.signers[0].sign_time_after.as_deref(),
            Some("2025-06-15T12:30:45Z")
        );
        let path = dec.file_rules.iter().find_map(|r| r.file_path.as_deref());
        assert_eq!(path, Some("%PROGRAMFILES%\\Acme\\*"));
        assert_eq!(dec.app_settings, p.app_settings);

        // Wrapped in PKCS#7 SignedData
        let wrapped = wrap_synthetic_pkcs7(&raw);
        let fp_signed = inspect_cip(&wrapped).unwrap();
        assert!(fp_signed.is_signed_envelope);
        assert_eq!(fp_signed.raw_sha256, fp.raw_sha256);
        assert_eq!(fp_signed.policy_id, p.policy_id);
    }

    #[test]
    fn unsupported_constructs_rejected_by_rust_compiler() {
        let mut p = CiPolicy::new_base(deterministic_guid("gate-1"), "Gate");
        p.policy_type = PolicyType::AppIdTagging;
        assert!(matches!(
            compile_cip(&p),
            Err(BinaryError::UnsupportedForRustCompiler {
                feature: "AppIdTagging",
                ..
            })
        ));

        let mut p2 = CiPolicy::new_base(deterministic_guid("gate-2"), "Gate 2");
        p2.scenarios[0].app_id_tags = Some(AppIdTags {
            enforce_dll: true,
            tags: Vec::new(),
        });
        assert!(matches!(
            compile_cip(&p2),
            Err(BinaryError::UnsupportedForRustCompiler {
                feature: "AppIDTags",
                ..
            })
        ));
    }

    #[test]
    fn decompiler_never_panics_on_truncated_or_garbage_input() {
        for bad in [
            &[][..],
            &[0u8; 4],
            &[0xFF; 68],
            &[0x30, 0x05, 0x06, 0x01, 0x00],
        ] {
            let _ = decompile_cip(bad);
        }
    }

    #[test]
    fn bin_covers_format_versions_legacy_features_errors_and_display() {
        // FormatVersion conversions
        for v in 1..=9 {
            let fv = FormatVersion::from_i32(v).unwrap();
            assert_eq!(fv.as_i32(), v);
            assert_eq!(fv.as_u32(), u32::try_from(v).unwrap());
        }
        assert_eq!(FormatVersion::from_i32(0), None);
        assert_eq!(FormatVersion::from_i32(10), None);

        // select_format_version across V2..=V8
        let mut p = CiPolicy::new_single_legacy("SelTest");
        assert_eq!(select_format_version(&p), FormatVersion::V2);
        let mut fr = FileRule::new("ID_ALLOW_A_1", FileRuleKind::Allow);
        fr.maximum_file_version = Some(VersionEx::new(2, 0, 0, 0));
        p.file_rules.push(fr);
        assert_eq!(select_format_version(&p), FormatVersion::V3);
        p.file_rules[0].internal_name = Some("in".into());
        assert_eq!(select_format_version(&p), FormatVersion::V4);
        p.file_rules[0].package_family_name = Some("Contoso.App_8wekyb3d8bbwe".into());
        assert_eq!(select_format_version(&p), FormatVersion::V5);
        p.format = PolicyFormat::Multiple;
        assert_eq!(select_format_version(&p), FormatVersion::V6);
        p.file_rules[0].file_path = Some("%WINDIR%\\a.exe".into());
        assert_eq!(select_format_version(&p), FormatVersion::V7);
        p.app_settings.push(AppSetting {
            app_manifest: "Contoso.Host".into(),
            name: "Mode".into(),
            values: vec!["Restricted".into()],
        });
        assert_eq!(select_format_version(&p), FormatVersion::V8);

        // Rich policy with inherited scenarios, Update/Supplemental/CiSigners,
        // ExceptAllow/ExceptDeny, Wellknown cert root, SignTimeAfter, all SettingValue kinds
        let mut rich = rich_policy("bin-rich-full");
        rich.signers.push(Signer {
            id: "ID_SIGNER_S_WK".into(),
            name: "WK".into(),
            cert_root: CertRoot::Wellknown(0x03),
            cert_ekus: Vec::new(),
            cert_issuer: None,
            cert_publisher: None,
            cert_oem_id: None,
            file_attrib_refs: Vec::new(),
            sign_time_after: Some("2025-06-15T12:30:00Z".into()),
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        rich.scenarios[0]
            .product_signers
            .denied_signers
            .push(DeniedSigner {
                signer_id: "ID_SIGNER_S_WK".into(),
                except_allow_rules: vec!["ID_ALLOW_A_1".into()],
            });
        let mut sc2 = SigningScenario::kernel_default();
        sc2.inherited_scenarios = vec![rich.scenarios[0].id.clone()];
        rich.scenarios.push(sc2);
        rich.update_policy_signers.push("ID_SIGNER_S_1".into());
        rich.supplemental_policy_signers
            .push("ID_SIGNER_S_WK".into());
        rich.ci_signers.push("ID_SIGNER_S_1".into());
        rich.settings.push(Setting {
            provider: "A".into(),
            key: "K".into(),
            value_name: "Bool".into(),
            value: SettingValue::Boolean(false),
            comment: None,
            origin: Origin::Palisade,
        });
        rich.settings.push(Setting {
            provider: "A".into(),
            key: "K".into(),
            value_name: "DWord".into(),
            value: SettingValue::DWord(99),
            comment: None,
            origin: Origin::Palisade,
        });
        rich.settings.push(Setting {
            provider: "A".into(),
            key: "K".into(),
            value_name: "Bin".into(),
            value: SettingValue::Binary(vec![1, 2, 3]),
            comment: None,
            origin: Origin::Palisade,
        });

        // Round-trip at V8 (and verify downgrade error when V8 sections present)
        let compiled_v8 = compile_cip_with_version(&rich, FormatVersion::V8).unwrap();
        let dec_v8 = decompile_cip(&compiled_v8).unwrap();
        assert_eq!(dec_v8.scenarios.len(), 3);
        assert!(compile_cip_with_version(&rich, FormatVersion::V7).is_err());

        // Strip version-gated sections progressively to round-trip V7..=V2
        let mut stripped = rich.clone();
        stripped.app_settings.clear();
        assert_eq!(
            decompile_cip(&compile_cip_with_version(&stripped, FormatVersion::V7).unwrap())
                .unwrap()
                .scenarios
                .len(),
            3
        );
        for fr in &mut stripped.file_rules {
            fr.file_path = None;
        }
        assert_eq!(
            decompile_cip(&compile_cip_with_version(&stripped, FormatVersion::V6).unwrap())
                .unwrap()
                .scenarios
                .len(),
            3
        );
        stripped.format = PolicyFormat::SingleLegacy;
        stripped.supplemental_policy_signers.clear();
        assert!(compile_cip_with_version(&stripped, FormatVersion::V5).is_ok());
        for fr in &mut stripped.file_rules {
            fr.package_family_name = None;
            fr.package_version = None;
        }
        assert!(compile_cip_with_version(&stripped, FormatVersion::V4).is_ok());
        for fr in &mut stripped.file_rules {
            fr.internal_name = None;
            fr.file_description = None;
            fr.product_name = None;
        }
        assert!(compile_cip_with_version(&stripped, FormatVersion::V3).is_ok());
        for fr in &mut stripped.file_rules {
            fr.maximum_file_version = None;
            fr.app_ids = None;
        }
        for s in &mut stripped.signers {
            s.sign_time_after = None;
        }
        assert!(compile_cip_with_version(&stripped, FormatVersion::V2).is_ok());

        // SingleLegacy roundtrip at V2
        let legacy = CiPolicy::new_single_legacy("LegacyBin");
        let legacy_bytes = compile_cip(&legacy).unwrap();
        let legacy_dec = decompile_cip(&legacy_bytes).unwrap();
        assert_eq!(legacy_dec.format, PolicyFormat::SingleLegacy);

        // Compile error paths: bad EKU hex, bad hash hex, bad TBS hex, dangling signer/EKU/scenario
        let mut bad_eku = rich.clone();
        bad_eku.ekus[0].value_hex = "ZZ".into();
        assert!(compile_cip(&bad_eku).is_err());

        let mut bad_hash = rich.clone();
        bad_hash.file_rules[1].hash = Some("ZZ".into());
        assert!(compile_cip(&bad_hash).is_err());

        let mut bad_tbs = rich.clone();
        bad_tbs.signers[0].cert_root = CertRoot::Tbs("ZZ".into());
        assert!(compile_cip(&bad_tbs).is_err());

        let mut bad_ref = rich.clone();
        bad_ref
            .update_policy_signers
            .push("ID_SIGNER_MISSING".into());
        assert!(compile_cip(&bad_ref).is_err());

        let mut bad_ts = rich.clone();
        bad_ts.signers[1].sign_time_after = Some("not-a-date".into());
        assert!(compile_cip(&bad_ts).is_err());

        // Unsupported constructs gated by UnsupportedForRustCompiler
        let mut app_id_pol = rich.clone();
        app_id_pol.policy_type = PolicyType::AppIdTagging;
        assert!(matches!(
            compile_cip(&app_id_pol),
            Err(BinaryError::UnsupportedForRustCompiler { .. })
        ));
        let mut extra_attr_pol = rich.clone();
        extra_attr_pol.file_rules[0]
            .extra_attrs
            .insert("Type".into(), "ManagedInstaller".into());
        assert!(matches!(
            compile_cip(&extra_attr_pol),
            Err(BinaryError::UnsupportedForRustCompiler { .. })
        ));
        let mut ext_pol = rich.clone();
        ext_pol
            .extensions
            .push(crate::native::ci::ir::OpaqueXmlElement {
                name: "Future".into(),
                raw_xml: "<Future/>".into(),
            });
        assert!(matches!(
            compile_cip(&ext_pol),
            Err(BinaryError::UnsupportedForRustCompiler { .. })
        ));

        // Corrupt header fields & tags to cover BinaryError variants in decompiler
        let valid_v8 = compile_cip_with_version(&rich, FormatVersion::V8).unwrap();
        let mut bad_ver = valid_v8.clone();
        bad_ver[0..4].copy_from_slice(&99_i32.to_le_bytes());
        assert!(matches!(
            decompile_cip(&bad_ver),
            Err(BinaryError::UnsupportedFormatVersion(99))
        ));

        let mut bad_hlen = valid_v8.clone();
        bad_hlen[0x40..0x44].copy_from_slice(&0x20_i32.to_le_bytes());
        assert!(matches!(
            decompile_cip(&bad_hlen),
            Err(BinaryError::InvalidHeaderLength(0x20))
        ));

        // Display impls for every BinaryError variant
        for err in [
            BinaryError::UnsupportedForRustCompiler {
                feature: "f",
                reason: "r".into(),
            },
            BinaryError::Truncated,
            BinaryError::LimitExceeded("lim"),
            BinaryError::UnsupportedFormatVersion(99),
            BinaryError::InvalidHeaderLength(0x10),
            BinaryError::InvalidString("s".into()),
            BinaryError::IndexOutOfRange("i".into()),
            BinaryError::InvalidTag {
                expected: 3,
                found: 9,
            },
            BinaryError::InvalidValue("v".into()),
            BinaryError::Pkcs7("p".into()),
        ] {
            assert!(!err.to_string().is_empty());
        }
    }

    proptest! {
        #[test]
        fn proptest_cip_roundtrip_versions_and_unicode(
            major in 0_u16..100,
            minor in 0_u16..100,
            build in 0_u16..5000,
            rev in 0_u16..5000,
            hvci in 0_u32..=15_u32,
            hash_b in any::<u8>(),
            suffix in "[a-zA-Z0-9_\\-\\.\\u{00E9}\\u{4E2D}]{0,12}",
        ) {
            let mut p = rich_policy(&format!("prop-bin-{major}-{minor}-{hash_b}"));
            p.version = VersionEx::new(major, minor, build, rev);
            p.hvci_options = HvciOptions::from_bits(hvci).unwrap();
            p.file_rules[1].hash = Some(format!("{hash_b:02X}").repeat(32));
            p.file_rules[1].file_path = Some(format!("%WINDIR%\\{suffix}"));

            let bytes = compile_cip(&p).unwrap();
            let dec = decompile_cip(&bytes).unwrap();
            prop_assert_eq!(dec.version, p.version);
            prop_assert_eq!(dec.hvci_options, p.hvci_options);
            prop_assert_eq!(dec.policy_id, p.policy_id);
            prop_assert_eq!(dec.base_policy_id, p.base_policy_id);
            prop_assert_eq!(dec.options, p.options);
            prop_assert_eq!(&dec.file_rules[1].hash, &p.file_rules[1].hash);
            prop_assert_eq!(&dec.file_rules[1].file_path, &p.file_rules[1].file_path);
        }

        #[test]
        fn proptest_decompile_arbitrary_bytes_never_panics(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = decompile_cip(&data);
        }
    }

    #[test]
    fn cip_v8_app_settings_manifest_amplification_is_bounded() {
        // Start from a valid V8 policy, strip its empty V8 body, and append a
        // single 1 MiB manifest followed by 100 empty settings (~100 MiB if
        // cloned unconditionally, exceeding MAX_APP_SETTINGS_BYTES = 64 MiB).
        let mut p = rich_policy("v8-bomb");
        p.app_settings.clear();
        let mut bytes = compile_cip_with_version(&p, FormatVersion::V8).unwrap();
        // Truncate trailing V8 section (tag 8 + region_count 0 + terminator tag 9 = 12 bytes).
        assert_eq!(
            &bytes[bytes.len() - 12..],
            &[8, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0],
            "expected empty V8 section at end"
        );
        bytes.truncate(bytes.len() - 12);
        // Tag 8, 1 region, 1 MiB UTF-16 manifest ("A" * 1_048_576 = 2 MiB UTF-16LE), 100 settings.
        let manifest_chars = 1024 * 1024_usize;
        bytes.extend_from_slice(&8_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes()); // region_count = 1
        let byte_len = u32::try_from(manifest_chars * 2).unwrap();
        bytes.extend_from_slice(&byte_len.to_le_bytes());
        for _ in 0..manifest_chars {
            bytes.extend_from_slice(&(u16::from(b'A')).to_le_bytes());
        }
        bytes.extend_from_slice(&0_u32.to_le_bytes()); // NUL + padding
        bytes.extend_from_slice(&100_u32.to_le_bytes()); // 100 settings
        for _ in 0..100 {
            bytes.extend_from_slice(&0_u32.to_le_bytes()); // empty name
            bytes.extend_from_slice(&0_u32.to_le_bytes()); // terminator
            bytes.extend_from_slice(&0_u32.to_le_bytes()); // 0 values
        }
        bytes.extend_from_slice(&9_u32.to_le_bytes()); // V8 terminator tag
        assert_eq!(
            decompile_cip(&bytes),
            Err(BinaryError::LimitExceeded("AppSettings"))
        );
    }

    #[test]
    fn expand_app_ids_rejects_nested_macros_and_oversized_values() {
        let mut macros = BTreeMap::new();
        macros.insert("A", "$(B)$(B)");
        macros.insert("B", "$(C)$(C)");
        macros.insert("C", "$(D)$(D)");
        macros.insert("D", "XXXX");
        assert_eq!(
            expand_app_ids(Some("$(A)"), &macros),
            Err(BinaryError::InvalidValue(
                "macro `A` refers to another macro".to_owned()
            ))
        );
        // One level expands, next to literal text and an undefined macro.
        assert_eq!(
            expand_app_ids(Some("x$(D)y, $(NOPE)z, $(open"), &macros).unwrap(),
            vec!["xXXXXy", "$(NOPE)z", "$(open"]
        );

        // An oversized single-pass expansion is also rejected cleanly.
        let huge = "X".repeat(MAX_FIELD_BYTES / 2 + 10);
        let mut big = BTreeMap::new();
        big.insert("H", huge.as_str());
        assert_eq!(
            expand_app_ids(Some("$(H)$(H)"), &big),
            Err(BinaryError::LimitExceeded("AppIDs"))
        );

        // Oversized prefix, undefined macro literal, unclosed macro, and trailing text.
        let over_prefix = format!("{}$(D)", "P".repeat(MAX_FIELD_BYTES + 1));
        assert_eq!(
            expand_app_ids(Some(&over_prefix), &macros),
            Err(BinaryError::LimitExceeded("AppIDs"))
        );
        let over_unknown = format!("$({})", "U".repeat(MAX_FIELD_BYTES));
        assert_eq!(
            expand_app_ids(Some(&over_unknown), &macros),
            Err(BinaryError::LimitExceeded("AppIDs"))
        );
        let over_unclosed = format!("$({}", "O".repeat(MAX_FIELD_BYTES));
        assert_eq!(
            expand_app_ids(Some(&over_unclosed), &macros),
            Err(BinaryError::LimitExceeded("AppIDs"))
        );
        let over_tail = format!("$(D){}", "Z".repeat(MAX_FIELD_BYTES));
        assert_eq!(
            expand_app_ids(Some(&over_tail), &macros),
            Err(BinaryError::LimitExceeded("AppIDs"))
        );
    }
}
