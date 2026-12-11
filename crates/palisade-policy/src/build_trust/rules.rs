//! Version-floor auto-expiry engine, Palisade rule generator, and OS-native
//! supplemental policy emitter for CI build auto-trust (#167).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_core::{Guid, RuleId, Uuid7};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::model::{
    Action, Criterion, Effects, EnforcementOverride, Field, Match, Metadata, OnExpire, Operator,
    Rule, RuleMetadata, RuleSource, Timestamp,
};
use crate::native::ci::ir::{
    AllowedSigner, CertRoot, CiPolicy, FileRule, FileRuleKind, Origin, SCENARIO_USER, Signer,
};
use crate::native::ci::xml::{XmlEmitOptions, XmlError, emit_xml};

use super::model::{
    BuildSigningCert, BuildVersion, CertProfile, EmergencyRevocation, MinVersionPolicy,
    RevocationTarget, RingBinding, SECONDS_PER_DAY, SignedReleaseRecord, TrustedBuildSource,
};

/// Computed version-floor and expiry state for one `(product, ring)` pair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RingFloorComputation {
    /// Product name (`ProductName`).
    pub product_name: String,
    /// Deployment ring name.
    pub ring: String,
    /// Device group ID bound to `ring`.
    pub device_group_id: String,
    /// Effective minimum version trusted right now (respecting active grace periods).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_min_version: Option<BuildVersion>,
    /// Target minimum version once any active grace period elapses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_min_version: Option<BuildVersion>,
    /// UTC Unix seconds when the grace period ends and `active_min_version`
    /// advances to `target_min_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_until_unix_secs: Option<i64>,
    /// Versions superseded and past their grace period (no longer trusted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_versions: Vec<BuildVersion>,
    /// Eligible versions currently at or above `active_min_version`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_versions: Vec<BuildVersion>,
    /// Expiry timestamp (UTC Unix seconds) for ephemeral `ring-dev` rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev_expires_at_unix_secs: Option<i64>,
}

/// Generated Palisade and OS-native supplemental policy bundle for one
/// `(product, ring)` pair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedRingPolicy {
    /// Owning [`TrustedBuildSource::id`].
    pub source_id: String,
    /// Product name (`ProductName`).
    pub product_name: String,
    /// Deployment ring name.
    pub ring: String,
    /// Target device group ID.
    pub device_group_id: String,
    /// Computed version floor and grace metadata.
    pub floor: RingFloorComputation,
    /// Generated Palisade file-publisher allow rules.
    pub palisade_allow_rules: Vec<Rule>,
    /// Generated Palisade deny-wins emergency revocation rules.
    pub palisade_deny_rules: Vec<Rule>,
    /// Generated OS-native supplemental code integrity policy IR.
    pub supplemental_policy: CiPolicy,
}

/// Outcome of checking whether a signed artefact is trusted on a ring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TrustCheckOutcome {
    /// Artefact meets the active ring floor and is not revoked.
    Trusted {
        /// Active version floor satisfied by the artefact.
        active_min_version: BuildVersion,
    },
    /// Artefact is explicitly blocked by an emergency revocation (deny-wins).
    Revoked {
        /// Identifier of the matching revocation.
        revocation_id: String,
        /// Operator reason for the revocation.
        reason: String,
    },
    /// Artefact is below the ring's active minimum version floor.
    BelowFloor {
        /// Current minimum version required by the ring.
        active_min_version: BuildVersion,
    },
    /// No active signed release exists on the ring (or all dev builds expired).
    NoActiveFloor,
}

/// Computes the active minimum-version floor, target floor, grace deadline,
/// and retired versions for `(product_name, ring)` at `now_unix_secs`.
#[must_use]
pub fn compute_ring_floor(
    source: &TrustedBuildSource,
    ring: &RingBinding,
    product_name: &str,
    releases: &[SignedReleaseRecord],
    now_unix_secs: i64,
) -> RingFloorComputation {
    let dev_ttl_secs = i64::from(source.dev_ttl_days).saturating_mul(SECONDS_PER_DAY);
    let grace_secs = i64::from(source.grace_period_days).saturating_mul(SECONDS_PER_DAY);

    // Filter eligible releases and deduplicate by version (keeping latest promotion
    // and latest signing timestamp per version).
    let mut by_version: BTreeMap<BuildVersion, (i64, i64)> = BTreeMap::new();
    for rec in releases {
        if !is_release_eligible(source, ring, product_name, rec, now_unix_secs, dev_ttl_secs) {
            continue;
        }
        by_version
            .entry(rec.version)
            .and_modify(|(promoted, signed)| {
                *promoted = (*promoted).max(rec.promoted_at_unix_secs);
                *signed = (*signed).max(rec.signed_at_unix_secs);
            })
            .or_insert((rec.promoted_at_unix_secs, rec.signed_at_unix_secs));
    }

    // Highest version first.
    let descending: Vec<(BuildVersion, i64, i64)> = by_version
        .into_iter()
        .rev()
        .map(|(v, (promoted, signed))| (v, promoted, signed))
        .collect();

    let dev_expires_at_unix_secs = if ring.is_dev_ring() {
        descending
            .iter()
            .map(|(_, _, signed)| signed.saturating_add(dev_ttl_secs))
            .max()
    } else {
        None
    };

    let (active_min_version, target_min_version, grace_until_unix_secs, trusted, retired) =
        match source.min_version_policy {
            MinVersionPolicy::AnyAtOrAbove(floor) => {
                let mut trusted_v = Vec::new();
                let mut retired_v = Vec::new();
                for &(v, _, _) in &descending {
                    if v >= floor {
                        trusted_v.push(v);
                    } else {
                        retired_v.push(v);
                    }
                }
                (Some(floor), Some(floor), None, trusted_v, retired_v)
            }
            MinVersionPolicy::LatestOnly => {
                compute_latest_n_floor(&descending, 1, grace_secs, now_unix_secs)
            }
            MinVersionPolicy::LatestN(n) => {
                let keep = usize::from(n.max(1));
                compute_latest_n_floor(&descending, keep, grace_secs, now_unix_secs)
            }
        };

    RingFloorComputation {
        product_name: product_name.to_owned(),
        ring: ring.ring.clone(),
        device_group_id: ring.device_group_id.clone(),
        active_min_version,
        target_min_version,
        grace_until_unix_secs,
        retired_versions: retired,
        trusted_versions: trusted,
        dev_expires_at_unix_secs,
    }
}

/// Computes floors for every `(product, ring)` pair declared by `source`.
#[must_use]
pub fn compute_all_ring_floors(
    source: &TrustedBuildSource,
    releases: &[SignedReleaseRecord],
    now_unix_secs: i64,
) -> Vec<RingFloorComputation> {
    let mut out = Vec::with_capacity(
        source
            .product_names
            .len()
            .saturating_mul(source.rings.len()),
    );
    for product in &source.product_names {
        for ring in &source.rings {
            out.push(compute_ring_floor(
                source,
                ring,
                product,
                releases,
                now_unix_secs,
            ));
        }
    }
    out
}

/// Evaluates whether an artefact `(product_name, version, artefact_hash)` is
/// trusted on a ring given its computed floor and active emergency revocations.
///
/// Emergency revocations always win over publisher allows (deny-wins).
#[must_use]
pub fn is_artefact_trusted_on_ring(
    floor: &RingFloorComputation,
    version: BuildVersion,
    artefact_hash: Option<&str>,
    revocations: &[EmergencyRevocation],
) -> TrustCheckOutcome {
    for rev in revocations {
        if rev.matches_artefact(&floor.product_name, version, artefact_hash) {
            return TrustCheckOutcome::Revoked {
                revocation_id: rev.id.clone(),
                reason: rev.reason.clone(),
            };
        }
    }
    let Some(active_min_version) = floor.active_min_version else {
        return TrustCheckOutcome::NoActiveFloor;
    };
    if version >= active_min_version {
        TrustCheckOutcome::Trusted { active_min_version }
    } else {
        TrustCheckOutcome::BelowFloor { active_min_version }
    }
}

/// Generates Palisade file-publisher allow rules, deny-wins revocation rules,
/// and an OS-native supplemental [`CiPolicy`] for one `(product, ring)`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn generate_ring_policy(
    source: &TrustedBuildSource,
    ring: &RingBinding,
    product_name: &str,
    certs: &[BuildSigningCert],
    releases: &[SignedReleaseRecord],
    revocations: &[EmergencyRevocation],
    base_policy_id: Guid,
    now_unix_secs: i64,
) -> GeneratedRingPolicy {
    let floor = compute_ring_floor(source, ring, product_name, releases, now_unix_secs);

    let matching_certs: Vec<&BuildSigningCert> = certs
        .iter()
        .filter(|cert| {
            source.cert_ids.iter().any(|id| id == &cert.cert_id)
                && ring.allowed_cert_profiles.contains(&cert.profile)
                && (!cert.profile.is_dev_only() || ring.dev_profile_only)
        })
        .collect();

    let mut palisade_allow_rules = Vec::new();
    if let Some(min_version) = floor.active_min_version {
        for cert in &matching_certs {
            palisade_allow_rules.push(build_palisade_allow_rule(
                source,
                ring,
                product_name,
                cert,
                min_version,
                floor.dev_expires_at_unix_secs,
            ));
        }
    }

    let matching_revocations: Vec<&EmergencyRevocation> = revocations
        .iter()
        .filter(|r| {
            r.product_name
                .trim()
                .eq_ignore_ascii_case(product_name.trim())
        })
        .collect();

    let palisade_deny_rules: Vec<Rule> = matching_revocations
        .iter()
        .map(|rev| generate_emergency_revocation_rule(rev))
        .collect();

    let supplemental_policy = build_supplemental_policy(
        source,
        ring,
        product_name,
        &matching_certs,
        floor.active_min_version,
        &matching_revocations,
        base_policy_id,
    );

    GeneratedRingPolicy {
        source_id: source.id.clone(),
        product_name: product_name.to_owned(),
        ring: ring.ring.clone(),
        device_group_id: ring.device_group_id.clone(),
        floor,
        palisade_allow_rules,
        palisade_deny_rules,
        supplemental_policy,
    }
}

/// Generates Palisade and OS-native supplemental policies for every
/// `(product, ring)` pair declared by `source`.
#[must_use]
pub fn generate_source_policies(
    source: &TrustedBuildSource,
    certs: &[BuildSigningCert],
    releases: &[SignedReleaseRecord],
    revocations: &[EmergencyRevocation],
    base_policy_id: Guid,
    now_unix_secs: i64,
) -> Vec<GeneratedRingPolicy> {
    let mut out = Vec::with_capacity(
        source
            .product_names
            .len()
            .saturating_mul(source.rings.len()),
    );
    for product in &source.product_names {
        for ring in &source.rings {
            out.push(generate_ring_policy(
                source,
                ring,
                product,
                certs,
                releases,
                revocations,
                base_policy_id,
                now_unix_secs,
            ));
        }
    }
    out
}

/// Generates a deny-wins Palisade [`Rule`] for an [`EmergencyRevocation`].
#[must_use]
pub fn generate_emergency_revocation_rule(revocation: &EmergencyRevocation) -> Rule {
    let match_tree = match &revocation.target {
        RevocationTarget::Hash { sha256 } => Match::Criterion(Criterion::new(
            Field::HashSha256,
            Operator::Equals,
            [sha256.to_ascii_lowercase()],
        )),
        RevocationTarget::Version { version } => Match::All(vec![
            Match::Criterion(Criterion::new(
                Field::MetaProductName,
                Operator::Equals,
                [revocation.product_name.as_str()],
            )),
            Match::Criterion(Criterion::new(
                Field::MetaFileVersion,
                Operator::VersionEq,
                [version.to_string()],
            )),
        ]),
        RevocationTarget::VersionRange { min, max } => Match::All(vec![
            Match::Criterion(Criterion::new(
                Field::MetaProductName,
                Operator::Equals,
                [revocation.product_name.as_str()],
            )),
            Match::Criterion(Criterion::new(
                Field::MetaFileVersion,
                Operator::VersionBetween,
                [min.to_string(), max.to_string()],
            )),
        ]),
    };

    let rule_id =
        deterministic_rule_id(&["emergency-revoke", &revocation.id, &revocation.product_name]);
    let name = truncate_name(&format!(
        "Emergency revoke: {} ({})",
        revocation.product_name, revocation.id
    ));
    let metadata = RuleMetadata::from(Metadata {
        justification: Some(revocation.reason.clone()),
        source: Some(RuleSource::Manual),
        tags: vec!["build-trust".to_owned(), "emergency-revoke".to_owned()],
        ..Metadata::default()
    });

    Rule {
        id: rule_id,
        display_id: None,
        name,
        description: Some(format!(
            "Deny-wins emergency revocation `{}` for `{}`: {}",
            revocation.id, revocation.product_name, revocation.reason
        )),
        enabled: true,
        activates_at: Timestamp::checked(revocation.revoked_at_unix_secs),
        expires_at: None,
        on_expire: OnExpire::default(),
        object_types: Vec::new(),
        match_: match_tree,
        catch_all: false,
        attribute: false,
        action: Action::deny(),
        effects: Effects::default(),
        order: None,
        priority: None,
        enforcement_override: EnforcementOverride::AlwaysEnforce,
        scope: None,
        metadata,
    }
}

/// Emits a generated supplemental [`CiPolicy`] as deterministic UTF-8 XML.
pub fn emit_supplemental_xml(policy: &CiPolicy) -> Result<String, XmlError> {
    let bytes = emit_xml(policy, &XmlEmitOptions::default())?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

// ============================================================================
// Internal helpers
// ============================================================================

fn is_release_eligible(
    source: &TrustedBuildSource,
    ring: &RingBinding,
    product_name: &str,
    rec: &SignedReleaseRecord,
    now_unix_secs: i64,
    dev_ttl_secs: i64,
) -> bool {
    if !rec
        .product_name
        .trim()
        .eq_ignore_ascii_case(product_name.trim())
    {
        return false;
    }
    if !rec.ring.trim().eq_ignore_ascii_case(ring.ring.trim()) {
        return false;
    }
    if !source.cert_ids.iter().any(|id| id == &rec.cert_id) {
        return false;
    }
    if !ring.allowed_cert_profiles.contains(&rec.cert_profile) {
        return false;
    }
    if rec.cert_profile == CertProfile::RingDev {
        if !ring.dev_profile_only {
            return false;
        }
        let expires_at = rec.signed_at_unix_secs.saturating_add(dev_ttl_secs);
        if now_unix_secs >= expires_at {
            return false;
        }
    }
    if source.require_provenance && !rec.has_valid_provenance {
        return false;
    }
    if !source.allows_repository(&rec.repository) {
        return false;
    }
    true
}

type FloorParts = (
    Option<BuildVersion>,
    Option<BuildVersion>,
    Option<i64>,
    Vec<BuildVersion>,
    Vec<BuildVersion>,
);

fn compute_latest_n_floor(
    descending: &[(BuildVersion, i64, i64)],
    keep: usize,
    grace_secs: i64,
    now_unix_secs: i64,
) -> FloorParts {
    if descending.is_empty() {
        return (None, None, None, Vec::new(), Vec::new());
    }

    let target_idx = descending.len().min(keep) - 1;
    let target_floor = descending[target_idx].0;

    let mut active_floor = target_floor;
    let mut grace_until: Option<i64> = None;

    for (idx, &(version, _, _)) in descending.iter().enumerate().skip(keep) {
        // Version at `idx` was pushed out of the top `keep` when the `keep`-th
        // newer version above it (`descending[idx - keep]`) entered the ring.
        let superseded_at = descending[idx - keep].1;
        let deadline = superseded_at.saturating_add(grace_secs);
        if now_unix_secs < deadline {
            active_floor = active_floor.min(version);
            grace_until = Some(match grace_until {
                Some(prev) => prev.max(deadline),
                None => deadline,
            });
        }
    }

    let mut trusted = Vec::new();
    let mut retired = Vec::new();
    for &(version, _, _) in descending {
        if version >= active_floor {
            trusted.push(version);
        } else {
            retired.push(version);
        }
    }

    (
        Some(active_floor),
        Some(target_floor),
        grace_until,
        trusted,
        retired,
    )
}

fn build_palisade_allow_rule(
    source: &TrustedBuildSource,
    ring: &RingBinding,
    product_name: &str,
    cert: &BuildSigningCert,
    min_version: BuildVersion,
    dev_expires_at_unix_secs: Option<i64>,
) -> Rule {
    let mut criteria = vec![
        Match::Criterion(Criterion::new(
            Field::SignerIssuer,
            Operator::Equals,
            [cert.issuer_cn.as_str()],
        )),
        Match::Criterion(Criterion::new(
            Field::SignerPublisher,
            Operator::Equals,
            [cert.publisher_cn.as_str()],
        )),
        Match::Criterion(Criterion::new(
            Field::MetaProductName,
            Operator::Equals,
            [product_name],
        )),
        Match::Criterion(Criterion::new(
            Field::MetaFileVersion,
            Operator::VersionGe,
            [min_version.to_string()],
        )),
    ];

    if let Some(tp) = &cert.leaf_thumbprint_sha256 {
        criteria.push(Match::Criterion(Criterion::new(
            Field::SignerLeafThumbprint,
            Operator::Equals,
            [tp.to_ascii_lowercase()],
        )));
    }

    if ring.is_dev_ring() {
        criteria.push(Match::Criterion(Criterion::new(
            Field::DeviceTags,
            Operator::MemberOf,
            ["profile:dev"],
        )));
    }

    let rule_id = deterministic_rule_id(&[
        "build-trust-allow",
        &source.id,
        product_name,
        &ring.ring,
        &cert.cert_id,
    ]);
    let name = truncate_name(&format!(
        "Build trust: {product_name} ({} >= {min_version})",
        ring.ring
    ));
    let expires_at = dev_expires_at_unix_secs.and_then(Timestamp::checked);
    let metadata = RuleMetadata::from(Metadata {
        tags: vec![
            "build-trust".to_owned(),
            format!("ring:{}", ring.ring),
            format!("group:{}", ring.device_group_id),
            format!("profile:{}", cert.profile.as_str()),
        ],
        ..Metadata::default()
    });

    Rule {
        id: rule_id,
        display_id: None,
        name,
        description: Some(format!(
            "Auto-trust `{product_name}` >= {min_version} on `{}` (group `{}`) via cert `{}` ({})",
            ring.ring,
            ring.device_group_id,
            cert.cert_id,
            cert.profile.as_str()
        )),
        enabled: true,
        activates_at: None,
        expires_at,
        on_expire: OnExpire::default(),
        object_types: Vec::new(),
        match_: Match::All(criteria),
        catch_all: false,
        attribute: false,
        action: Action::Allow {},
        effects: Effects::default(),
        order: None,
        priority: None,
        enforcement_override: EnforcementOverride::Inherit,
        scope: None,
        metadata,
    }
}

fn build_supplemental_policy(
    source: &TrustedBuildSource,
    ring: &RingBinding,
    product_name: &str,
    certs: &[&BuildSigningCert],
    active_min_version: Option<BuildVersion>,
    revocations: &[&EmergencyRevocation],
    base_policy_id: Guid,
) -> CiPolicy {
    let policy_id = deterministic_guid(&[
        "palisade-build-trust-supplemental",
        &source.id,
        product_name,
        &ring.ring,
    ]);
    let friendly = format!("Palisade Build Trust - {product_name} ({})", ring.ring);
    let mut policy = CiPolicy::new_supplemental(policy_id, base_policy_id, friendly);

    if let Some(min_version) = active_min_version {
        let fa_id = "ID_FILEATTRIB_F_BUILD_TRUST_1".to_owned();
        let mut fa = FileRule::new(fa_id.clone(), FileRuleKind::FileAttrib);
        fa.friendly_name = Some(format!("{product_name} >= {min_version}"));
        fa.product_name = Some(product_name.to_owned());
        fa.minimum_file_version = Some(min_version.to_version_ex());
        if !certs.is_empty() {
            policy.file_rules.push(fa);
        }

        for (idx, cert) in certs.iter().enumerate() {
            let signer_id = format!("ID_SIGNER_S_BUILD_TRUST_{}", idx + 1);
            policy.signers.push(Signer {
                id: signer_id.clone(),
                name: format!("{} ({})", cert.publisher_cn, cert.cert_id),
                sign_time_after: None,
                cert_root: CertRoot::Tbs(cert.root_tbs_sha256.to_ascii_uppercase()),
                cert_ekus: Vec::new(),
                cert_issuer: Some(cert.issuer_cn.clone()),
                cert_publisher: Some(cert.publisher_cn.clone()),
                cert_oem_id: None,
                file_attrib_refs: vec![fa_id.clone()],
                comment: Some(format!(
                    "ring={} profile={}",
                    ring.ring,
                    cert.profile.as_str()
                )),
                origin: Origin::Palisade,
                backref: None,
            });
            for sc in policy
                .scenarios
                .iter_mut()
                .filter(|s| s.value == SCENARIO_USER)
            {
                sc.product_signers.allowed_signers.push(AllowedSigner {
                    signer_id: signer_id.clone(),
                    except_deny_rules: Vec::new(),
                });
            }
        }
    }

    for (idx, rev) in revocations.iter().enumerate() {
        let deny_id = format!("ID_DENY_D_REVOKE_{}", idx + 1);
        let mut deny = FileRule::new(deny_id.clone(), FileRuleKind::Deny);
        deny.friendly_name = Some(format!("Emergency revoke {}", rev.id));
        match &rev.target {
            RevocationTarget::Hash { sha256 } => {
                deny.hash = Some(sha256.to_ascii_uppercase());
            }
            RevocationTarget::Version { version } => {
                deny.product_name = Some(rev.product_name.clone());
                deny.minimum_file_version = Some(version.to_version_ex());
                deny.maximum_file_version = Some(version.to_version_ex());
            }
            RevocationTarget::VersionRange { min, max } => {
                deny.product_name = Some(rev.product_name.clone());
                deny.minimum_file_version = Some(min.to_version_ex());
                deny.maximum_file_version = Some(max.to_version_ex());
            }
        }
        policy.file_rules.push(deny);
        for sc in policy
            .scenarios
            .iter_mut()
            .filter(|s| s.value == SCENARIO_USER)
        {
            sc.product_signers.file_rules_ref.push(deny_id.clone());
        }
    }

    policy
}

fn deterministic_hash_16(parts: &[&str]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn deterministic_rule_id(parts: &[&str]) -> RuleId {
    const FALLBACK: Uuid7 =
        match Uuid7::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]) {
            Some(id) => id,
            None => panic!("valid UUIDv7 constant"),
        };
    let mut bytes = deterministic_hash_16(parts);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    RuleId(Uuid7::from_bytes(bytes).unwrap_or(FALLBACK))
}

fn deterministic_guid(parts: &[&str]) -> Guid {
    Guid::from_v4_bytes(deterministic_hash_16(parts))
}

fn truncate_name(s: &str) -> String {
    if s.chars().count() <= 128 {
        s.to_owned()
    } else {
        s.chars().take(128).collect()
    }
}
