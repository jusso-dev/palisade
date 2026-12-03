//! Signature validity evaluation: timestamps, expiry, revocation, and relaxations (#50).

#![forbid(unsafe_code)]

use palisade_core::VerificationError;
use serde::{Deserialize, Serialize};

use super::chain::{CertificatePin, ChainReport, TrustConfig};
use super::eku;
use super::revocation::{
    CertRevocation, Coverage, CrlCache, RevocationFailure, RevocationSet, RevokedCertificate,
};
use super::signature::{
    BadSignature, KeyAlgorithm, SignatureInfo, SignatureReport, SignatureStatus, SignatureWarning,
    SigningState, Unsupported,
};
use super::timestamp::{TimestampBudget, TimestampInfo, TimestampStatus, verify_timestamps_within};
use super::trust::{
    SignerIdentity, SignerTrust, TrustReport, UntrustedReason, best_by_digest, identity,
};
use super::x509::CertSummary;
use crate::hash::Digest;
use crate::pe::version::VersionInfo;

/// Policy governing how certificate expiry affects a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpiryPolicy {
    /// Expiry never fails a signature (state is still reported).
    Ignore,
    /// Valid while chain is valid now or proven by a trusted timestamp (default).
    #[default]
    TimestampAware,
    /// Expired certificates always fail, timestamp or not.
    Strict,
}

/// Per-certificate relaxation bitmask carried on trusted-publisher rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
pub struct ErrorIgnoreFlags(pub u8);

impl ErrorIgnoreFlags {
    /// Ignore expiry failures.
    pub const IGNORE_EXPIRY: u8 = 0x01;
    /// Ignore unknown revocation state even under fail-closed policy.
    pub const IGNORE_REVOCATION_UNKNOWN: u8 = 0x02;
    /// Ignore code-signing EKU or `digitalSignature` key usage failures.
    pub const IGNORE_INVALID_USAGE: u8 = 0x04;
    /// Allow a complete self-signed chain that reaches no configured anchor.
    pub const ALLOW_UNTRUSTED_ROOT: u8 = 0x08;
    /// Ignore certificate time-nesting violations.
    pub const IGNORE_TIME_NESTING: u8 = 0x10;
    /// Allow the pinned issuer to sign despite basic constraints violations.
    pub const IGNORE_BASIC_CONSTRAINTS: u8 = 0x20;
    /// All relaxation flags.
    pub const ALL: u8 = 0x3f;

    /// Whether all bits of `flag` are set.
    #[must_use]
    pub const fn contains(self, flag: u8) -> bool {
        self.0 & flag == flag
    }
}

/// Individual relaxation flag recorded in the decision trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IgnoreFlag {
    /// [`ErrorIgnoreFlags::IGNORE_EXPIRY`].
    IgnoreExpiry,
    /// [`ErrorIgnoreFlags::IGNORE_REVOCATION_UNKNOWN`].
    IgnoreRevocationUnknown,
    /// [`ErrorIgnoreFlags::IGNORE_INVALID_USAGE`].
    IgnoreInvalidUsage,
    /// [`ErrorIgnoreFlags::ALLOW_UNTRUSTED_ROOT`].
    AllowUntrustedRoot,
    /// [`ErrorIgnoreFlags::IGNORE_TIME_NESTING`].
    IgnoreTimeNesting,
    /// [`ErrorIgnoreFlags::IGNORE_BASIC_CONSTRAINTS`].
    IgnoreBasicConstraints,
}

impl IgnoreFlag {
    const fn bit(self) -> u8 {
        match self {
            Self::IgnoreExpiry => ErrorIgnoreFlags::IGNORE_EXPIRY,
            Self::IgnoreRevocationUnknown => ErrorIgnoreFlags::IGNORE_REVOCATION_UNKNOWN,
            Self::IgnoreInvalidUsage => ErrorIgnoreFlags::IGNORE_INVALID_USAGE,
            Self::AllowUntrustedRoot => ErrorIgnoreFlags::ALLOW_UNTRUSTED_ROOT,
            Self::IgnoreTimeNesting => ErrorIgnoreFlags::IGNORE_TIME_NESTING,
            Self::IgnoreBasicConstraints => ErrorIgnoreFlags::IGNORE_BASIC_CONSTRAINTS,
        }
    }
}

/// Relaxations attached to one pinned certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertificateOptions {
    /// Human-readable label for reports and warnings.
    pub label: String,
    /// Certificate pin (thumbprint or TBS hash).
    pub pin: CertificatePin,
    /// Relaxation flags to apply.
    pub flags: ErrorIgnoreFlags,
}

/// Policy-controlled validity settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidityPolicy {
    /// Expiry handling mode.
    pub expiry_policy: ExpiryPolicy,
    /// Reject SHA-1 timestamps whose latest bound exceeds this Unix timestamp.
    pub sha1_timestamp_cutoff: Option<i64>,
    /// Require trusted signing time (earliest bound) at or after this Unix timestamp.
    pub sign_time_after: Option<i64>,
    /// Require a trusted timestamp.
    pub requires_countersignature: bool,
    /// Honour trusted signing time before revocation date (default `true`).
    pub revocation_honours_timestamp: bool,
    /// Compromise revocation reasons override timestamps (default `true`).
    pub strict_key_compromise: bool,
    /// Minimum RSA key size in bits across the full chain.
    pub min_rsa_bits: Option<u32>,
    /// Minimum EC key size in bits across the full chain.
    pub min_ec_bits: Option<u32>,
    /// Require every certificate to nest within its issuer's validity period.
    pub require_time_nesting: bool,
    /// Per-certificate relaxations.
    pub certificate_options: Vec<CertificateOptions>,
}

impl ValidityPolicy {
    /// Forwards `IGNORE_BASIC_CONSTRAINTS` certificate pins to `config` for chain building.
    pub fn relax_trust(&self, config: &mut TrustConfig) {
        for option in &self.certificate_options {
            if option
                .flags
                .contains(ErrorIgnoreFlags::IGNORE_BASIC_CONSTRAINTS)
            {
                config.ignore_basic_constraints(option.pin.clone());
            }
        }
    }
}

impl Default for ValidityPolicy {
    fn default() -> Self {
        Self {
            expiry_policy: ExpiryPolicy::TimestampAware,
            sha1_timestamp_cutoff: None,
            sign_time_after: None,
            requires_countersignature: false,
            revocation_honours_timestamp: true,
            strict_key_compromise: true,
            min_rsa_bits: None,
            min_ec_bits: None,
            require_time_nesting: false,
            certificate_options: Vec::new(),
        }
    }
}

/// Inputs [`evaluate_validity`] judges against.
#[derive(Debug, Clone, Copy)]
pub struct ValidityContext<'a> {
    /// Current wall-clock time in Unix seconds.
    pub now: i64,
    /// Lower bound on real time; `now` before this marks the clock suspect.
    pub clock_floor: Option<i64>,
    /// Validity policy settings.
    pub policy: &'a ValidityPolicy,
    /// Caller-supplied revocation data.
    pub revocation: &'a RevocationSet,
    /// Trust configuration for timestamping authorities.
    pub tsa_trust: &'a TrustConfig,
    /// File digests checked against revoked-hash entries.
    pub file_digests: &'a [Digest],
    /// Optional PE version resource for primary signer identity.
    pub version: Option<&'a VersionInfo>,
}

/// Time-validity outcome for a signature's certificate chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeValidity {
    /// No trusted timestamp and every certificate is valid now.
    Valid,
    /// Trusted signing time lies inside every certificate's validity period.
    ValidTimestamped,
    /// Trusted signing time lies outside a certificate's validity period.
    SignedOutsideValidity,
    /// Expired now (without timestamp, with Lifetime Signing, or under Strict policy).
    Expired,
    /// No trusted timestamp and a certificate is not yet valid.
    NotYetValid,
}

/// Suppressed verification failure recorded for the decision trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RelaxedCheck {
    /// Relaxation flag applied.
    pub flag: IgnoreFlag,
    /// Index into [`ValidityPolicy::certificate_options`].
    pub option: usize,
    /// Suppressed error code.
    pub suppressed: VerificationError,
}

/// Revocation record for one certificate on a chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainRevocation {
    /// Leaf-first position on the full chain.
    pub position: usize,
    /// Certificate SHA-256 thumbprint.
    pub sha256_thumbprint: String,
    /// Raw revocation state.
    pub state: CertRevocation,
    /// Whether this record counts against the signature after timestamp rules.
    pub effective: bool,
}

/// Non-fatal warning recorded during validity evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ValidityWarning {
    /// Certificate was revoked after the trusted signing time.
    RevokedAfterSigning {
        /// Chain position.
        position: usize,
    },
    /// Certificate revocation state is unknown under fail-open policy.
    RevocationUnknown {
        /// Chain position.
        position: usize,
    },
    /// Chain is not yet valid, excused because the clock is suspect.
    NotYetValidClockSuspect,
    /// Expiry was ignored under [`ExpiryPolicy::Ignore`].
    ExpiryIgnored,
    /// SHA-1 timestamp was dropped because it is past the cutoff.
    Sha1TimestampPastCutoff {
        /// Timestamp index.
        timestamp: usize,
    },
    /// TSA certificate revocation state is unknown under fail-open policy.
    TsaRevocationUnknown {
        /// Timestamp index.
        timestamp: usize,
    },
}

/// Confirmed issue on an authenticated signer at verification time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerIssue {
    /// Leaf expired without a verified timestamp inside its validity period.
    ExpiredLeaf,
    /// Effective revocation of a certificate in the signing chain.
    RevokedChain,
}

/// Validity verdict for one signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignatureValidity {
    /// Signature index in [`SignatureReport::signatures`].
    pub signature: usize,
    /// Confirmed signer issue, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_issue: Option<SignerIssue>,
    /// Verified timestamps.
    pub timestamps: Vec<TimestampInfo>,
    /// Index into [`Self::timestamps`] providing the trusted signing time.
    pub trusted_timestamp: Option<usize>,
    /// Earliest trusted signing time in Unix seconds.
    pub signing_time: Option<i64>,
    /// Chain time-validity state, if a chain exists.
    pub validity: Option<TimeValidity>,
    /// Whether the leaf carries the Lifetime Signing EKU.
    pub lifetime_signing: bool,
    /// Non-clean revocation records along the full chain.
    pub revocation: Vec<ChainRevocation>,
    /// Failures suppressed by per-certificate options.
    pub relaxed: Vec<RelaxedCheck>,
    /// All failures in check order.
    pub failures: Vec<VerificationError>,
    /// First failure, or [`VerificationError::Ok`].
    pub error: VerificationError,
    /// Non-fatal warnings.
    pub warnings: Vec<ValidityWarning>,
}

impl SignatureValidity {
    /// Whether the signature passed every check.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.error.is_ok()
    }
}

/// Validity verdict for all signatures of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidityReport {
    /// Per-signature verdicts in [`SignatureReport::signatures`] order.
    pub signatures: Vec<SignatureValidity>,
    /// Primary passing signature with the strongest digest, if any.
    pub primary: Option<usize>,
    /// Identity of the primary passing signer.
    pub identity: Option<SignerIdentity>,
    /// Overall file verification error (`Ok` when `primary` is `Some`).
    pub error: VerificationError,
    /// Effective evaluation time (`max(now, clock_floor)`).
    pub effective_now: i64,
    /// Whether `now` preceded `clock_floor`.
    pub clock_suspect: bool,
    /// Whether a file digest matched a revoked hash entry.
    pub file_revoked: bool,
}

impl ValidityReport {
    /// Primary signature's validity entry.
    #[must_use]
    pub fn primary_signature(&self) -> Option<&SignatureValidity> {
        self.primary.and_then(|i| self.signatures.get(i))
    }
}

/// Evaluates timestamps, expiry, revocation, and relaxations for every signature in `report`.
#[must_use]
pub fn evaluate_validity(
    report: &SignatureReport,
    trust: &TrustReport,
    ctx: &ValidityContext<'_>,
) -> ValidityReport {
    let effective_now = ctx.clock_floor.map_or(ctx.now, |f| f.max(ctx.now));
    let clock_suspect = ctx.clock_floor.is_some_and(|f| ctx.now < f);
    let file_revoked = ctx.revocation.file_revoked(ctx.file_digests).is_some();
    let mut budget = TimestampBudget::for_file();
    let mut crl_cache = CrlCache::new();
    let mut judge = Judge {
        ctx,
        effective_now,
        clock_suspect,
        file_revoked,
        crl_cache: &mut crl_cache,
    };
    let signatures: Vec<SignatureValidity> = report
        .signatures
        .iter()
        .map(|sig| {
            let signer = trust.signers.iter().find(|s| s.signature == sig.index);
            judge.signature(sig, signer, &mut budget)
        })
        .collect();

    let primary = best_by_digest(signatures.iter().filter(|v| v.is_ok()).filter_map(|v| {
        let sig = report.signatures.get(v.signature)?;
        Some((v.signature, sig.digest_alg, sig.signer_digest_alg))
    }));
    let identity = primary.and_then(|p| {
        let signer = trust.signers.iter().find(|s| s.signature == p)?;
        let mut id = identity(
            p,
            signer.chain.as_ref()?,
            signer.os_ci_compatible,
            ctx.version,
        );
        if let Some(t) = trust.identity.as_ref().filter(|t| t.signature == p) {
            id.package_display_name.clone_from(&t.package_display_name);
        }
        Some(id)
    });
    let error = match (primary, signatures.first(), &report.signing_state) {
        (Some(_), _, _) => VerificationError::Ok,
        (None, Some(first), _) => first.error,
        (None, None, _) if file_revoked => VerificationError::RevokedByHash,
        (None, None, SigningState::Invalid(_)) => VerificationError::MalformedSignature,
        (None, None, _) => VerificationError::NotSigned,
    };
    ValidityReport {
        signatures,
        primary,
        identity,
        error,
        effective_now,
        clock_suspect,
        file_revoked,
    }
}

struct Judge<'c, 'a> {
    ctx: &'c ValidityContext<'a>,
    effective_now: i64,
    clock_suspect: bool,
    file_revoked: bool,
    crl_cache: &'c mut CrlCache,
}

struct Verdict<'p> {
    options: &'p [CertificateOptions],
    pinned: Vec<usize>,
    failures: Vec<VerificationError>,
    relaxed: Vec<RelaxedCheck>,
    warnings: Vec<ValidityWarning>,
}

impl Verdict<'_> {
    fn fail(&mut self, error: VerificationError) {
        if !self.failures.contains(&error) {
            self.failures.push(error);
        }
    }

    fn fail_unless(&mut self, error: VerificationError, flag: IgnoreFlag) {
        let option = self.pinned.iter().copied().find(|i| {
            self.options
                .get(*i)
                .is_some_and(|o| o.flags.contains(flag.bit()))
        });
        match option {
            Some(option) => self.relax(RelaxedCheck {
                flag,
                option,
                suppressed: error,
            }),
            None => self.fail(error),
        }
    }

    fn relax(&mut self, relaxed: RelaxedCheck) {
        if !self.relaxed.contains(&relaxed) {
            self.relaxed.push(relaxed);
        }
    }

    fn warn(&mut self, warning: ValidityWarning) {
        if !self.warnings.contains(&warning) {
            self.warnings.push(warning);
        }
    }
}

impl Judge<'_, '_> {
    fn signature(
        &mut self,
        sig: &SignatureInfo,
        signer: Option<&SignerTrust>,
        budget: &mut TimestampBudget,
    ) -> SignatureValidity {
        let policy = self.ctx.policy;
        let chain = signer.and_then(|s| s.chain.as_ref());
        let chain_certs: Vec<&CertSummary> = chain
            .map(|c| c.full_chain_certs().collect())
            .unwrap_or_default();
        let pinned = policy
            .certificate_options
            .iter()
            .enumerate()
            .filter(|(_, o)| chain_certs.iter().any(|c| o.pin.matches(c)))
            .map(|(i, _)| i)
            .collect();
        let mut v = Verdict {
            options: &policy.certificate_options,
            pinned,
            failures: Vec::new(),
            relaxed: Vec::new(),
            warnings: Vec::new(),
        };

        if self.file_revoked {
            v.fail(VerificationError::RevokedByHash);
        }
        if let Some(e) = status_error(&sig.status) {
            v.fail(e);
        }
        match signer {
            Some(signer) => self.trust_failures(signer, chain, &mut v),
            None => v.fail(VerificationError::Generic),
        }
        if let Some(chain) = chain {
            self.chain_constraints(chain, &mut v);
        }
        if sig.status.is_valid() && chain.is_none() && v.failures.is_empty() {
            v.fail(VerificationError::ChainIncomplete);
        }

        let mut timestamps = if sig.status.is_valid() {
            verify_timestamps_within(sig, self.ctx.tsa_trust, budget)
        } else {
            Vec::new()
        };
        let mut sha1_dropped = false;
        for ts in &mut timestamps {
            self.post_check_timestamp(ts, &mut v, &mut sha1_dropped);
        }
        let trusted = timestamps
            .iter()
            .filter(|t| t.valid)
            .min_by_key(|t| t.time.unwrap_or(i64::MAX))
            .map(|t| t.index);
        let trusted_ts = trusted.and_then(|i| timestamps.get(i));
        let signing_time = trusted_ts.and_then(|t| t.time);
        let any_timestamp = !timestamps.is_empty();
        let no_time_code = if sha1_dropped {
            VerificationError::Sha1TimestampPastCutoff
        } else {
            VerificationError::SigningTimeUntrusted
        };

        let (mut revocation, mut validity, mut lifetime_signing) = (Vec::new(), None, false);
        if let Some(chain) = chain {
            let can_pass = chain.full_chain.anchored
                || v.relaxed
                    .iter()
                    .any(|r| r.flag == IgnoreFlag::AllowUntrustedRoot);
            if can_pass {
                self.revocation(
                    &chain_certs,
                    trusted_ts.and_then(|t| t.latest()),
                    &mut revocation,
                    &mut v,
                );
            }
            if policy.min_rsa_bits.is_some() || policy.min_ec_bits.is_some() {
                let ok = chain_certs
                    .iter()
                    .all(|c| match (&c.public_key_alg, c.key_bits) {
                        (KeyAlgorithm::Rsa, Some(bits)) => bits >= policy.min_rsa_bits.unwrap_or(0),
                        (KeyAlgorithm::Ec(_), Some(bits)) => {
                            bits >= policy.min_ec_bits.unwrap_or(0)
                        }
                        _ => false,
                    });
                if !ok {
                    v.fail(VerificationError::KeyTooSmall);
                }
            }
            let checked = periods(chain, &chain_certs);
            lifetime_signing = chain.leaf_has_eku(&eku::LIFETIME_SIGNING.id());
            let state = self.time_validity(&checked, trusted_ts, lifetime_signing, chain);
            validity = Some(state);
            self.expiry_failures(state, signing_time, any_timestamp, no_time_code, &mut v);
        }

        if sig.status.is_valid() {
            if let Some(after) = policy.sign_time_after {
                match trusted_ts.and_then(TimestampInfo::earliest) {
                    Some(earliest) if earliest >= after => {}
                    Some(_) => v.fail(VerificationError::SigningTimeUntrusted),
                    None => v.fail(no_time_code),
                }
            }
            if policy.requires_countersignature && trusted.is_none() {
                v.fail(VerificationError::CountersignatureRequired);
            }
        }

        let error = v.failures.first().copied().unwrap_or(VerificationError::Ok);
        let signer_issue = signer_issue(sig, signer, &v.failures, &timestamps, self.effective_now);
        SignatureValidity {
            signature: sig.index,
            signer_issue,
            timestamps,
            trusted_timestamp: trusted,
            signing_time,
            validity,
            lifetime_signing,
            revocation,
            relaxed: v.relaxed,
            failures: v.failures,
            error,
            warnings: v.warnings,
        }
    }

    fn trust_failures(
        &self,
        signer: &SignerTrust,
        chain: Option<&ChainReport>,
        v: &mut Verdict<'_>,
    ) {
        for reason in &signer.untrusted {
            match reason {
                UntrustedReason::NotValid => {}
                UntrustedReason::SignerCertificate(_) => {
                    v.fail(VerificationError::MalformedSignature)
                }
                UntrustedReason::NoTrustAnchor => {
                    if chain.is_some_and(|c| c.chain_complete) {
                        v.fail_unless(
                            VerificationError::UntrustedRoot,
                            IgnoreFlag::AllowUntrustedRoot,
                        );
                    } else {
                        v.fail(VerificationError::ChainIncomplete);
                    }
                }
                UntrustedReason::CodeSigningNotPermitted | UntrustedReason::SignerKeyUsage => {
                    v.fail_unless(
                        VerificationError::MissingRequiredEku,
                        IgnoreFlag::IgnoreInvalidUsage,
                    );
                }
            }
        }
    }

    fn chain_constraints(&self, chain: &ChainReport, v: &mut Verdict<'_>) {
        let options = &self.ctx.policy.certificate_options;
        for issuer in &chain.basic_constraints_ignored {
            let Some(cert) = chain.cert(*issuer) else {
                v.fail(VerificationError::BasicConstraintsViolated);
                continue;
            };
            let allowed = options.iter().position(|o| {
                o.pin.matches(cert) && o.flags.contains(ErrorIgnoreFlags::IGNORE_BASIC_CONSTRAINTS)
            });
            match allowed {
                Some(option) => v.relax(RelaxedCheck {
                    flag: IgnoreFlag::IgnoreBasicConstraints,
                    option,
                    suppressed: VerificationError::BasicConstraintsViolated,
                }),
                None => v.fail(VerificationError::BasicConstraintsViolated),
            }
        }
        if self.ctx.policy.require_time_nesting && !chain.time_nesting_violations.is_empty() {
            v.fail_unless(
                VerificationError::TimeNotNested,
                IgnoreFlag::IgnoreTimeNesting,
            );
        }
    }

    fn post_check_timestamp(
        &mut self,
        ts: &mut TimestampInfo,
        v: &mut Verdict<'_>,
        sha1_dropped: &mut bool,
    ) {
        if !ts.valid {
            return;
        }
        if let (Some(cutoff), Some(latest)) = (self.ctx.policy.sha1_timestamp_cutoff, ts.latest())
            && ts.uses_sha1()
            && latest > cutoff
        {
            ts.set_status(TimestampStatus::Sha1PastCutoff);
            *sha1_dropped = true;
            v.warn(ValidityWarning::Sha1TimestampPastCutoff {
                timestamp: ts.index,
            });
            return;
        }
        let Some(chain) = ts.tsa_chain.as_ref() else {
            return;
        };
        let certs: Vec<&CertSummary> = chain.full_chain_certs().collect();
        let latest = ts.latest();
        let (mut unknown, mut not_checked, mut revoked) = (false, false, false);
        for position in 0..certs.len() {
            let state =
                self.ctx
                    .revocation
                    .check(&certs, position, self.effective_now, self.crl_cache);
            let (entries, coverage) = state.parts();
            if self.any_counts(entries, latest) {
                revoked = true;
            }
            match coverage {
                Coverage::Good => {}
                Coverage::Unknown => unknown = true,
                Coverage::NotChecked => not_checked = true,
            }
        }
        if revoked {
            ts.set_status(TimestampStatus::TsaRevoked);
        } else if not_checked
            || (unknown && self.ctx.revocation.failure == RevocationFailure::FailClosed)
        {
            ts.set_status(TimestampStatus::TsaRevocationUnknown);
        } else if unknown {
            v.warn(ValidityWarning::TsaRevocationUnknown {
                timestamp: ts.index,
            });
        }
    }

    fn any_counts(&self, entries: &[RevokedCertificate], latest: Option<i64>) -> bool {
        entries.iter().any(|e| self.counts_against(e, latest))
    }

    fn counts_against(&self, entry: &RevokedCertificate, latest: Option<i64>) -> bool {
        let policy = self.ctx.policy;
        match (entry.revoked_at, latest) {
            (Some(revoked_at), Some(latest)) => {
                let before = latest < revoked_at;
                let strict = policy.strict_key_compromise && entry.reason.is_compromise();
                !(policy.revocation_honours_timestamp && before && !strict)
            }
            _ => true,
        }
    }

    fn revocation(
        &mut self,
        certs: &[&CertSummary],
        latest: Option<i64>,
        out: &mut Vec<ChainRevocation>,
        v: &mut Verdict<'_>,
    ) {
        for (position, cert) in certs.iter().enumerate() {
            let state =
                self.ctx
                    .revocation
                    .check(certs, position, self.effective_now, self.crl_cache);
            let (entries, coverage) = state.parts();
            if entries.is_empty() && coverage == Coverage::Good {
                continue;
            }
            let effective = if self.any_counts(entries, latest) {
                v.fail(VerificationError::Revoked);
                true
            } else {
                if !entries.is_empty() {
                    v.warn(ValidityWarning::RevokedAfterSigning { position });
                }
                match coverage {
                    Coverage::Good => false,
                    Coverage::NotChecked => {
                        v.fail(VerificationError::RevocationUnavailable);
                        true
                    }
                    Coverage::Unknown
                        if self.ctx.revocation.failure == RevocationFailure::FailClosed =>
                    {
                        v.fail_unless(
                            VerificationError::RevocationUnavailable,
                            IgnoreFlag::IgnoreRevocationUnknown,
                        );
                        true
                    }
                    Coverage::Unknown => {
                        v.warn(ValidityWarning::RevocationUnknown { position });
                        false
                    }
                }
            };
            out.push(ChainRevocation {
                position,
                sha256_thumbprint: cert.sha256_thumbprint.clone(),
                state,
                effective,
            });
        }
    }

    fn time_validity(
        &self,
        checked: &[&CertSummary],
        trusted: Option<&TimestampInfo>,
        lifetime_signing: bool,
        chain: &ChainReport,
    ) -> TimeValidity {
        let now = self.effective_now;
        let now_state = now_state(checked, now);
        let mut state = match trusted.and_then(|t| t.earliest().zip(t.latest())) {
            Some((earliest, latest)) => {
                if checked
                    .iter()
                    .all(|c| earliest >= c.not_before && latest <= c.not_after)
                {
                    TimeValidity::ValidTimestamped
                } else {
                    TimeValidity::SignedOutsideValidity
                }
            }
            None => now_state,
        };
        if lifetime_signing && chain.leaf_cert().is_some_and(|leaf| now > leaf.not_after) {
            state = TimeValidity::Expired;
        }
        if self.ctx.policy.expiry_policy == ExpiryPolicy::Strict
            && now_state == TimeValidity::Expired
        {
            state = TimeValidity::Expired;
        }
        state
    }

    fn expiry_failures(
        &self,
        state: TimeValidity,
        signing_time: Option<i64>,
        any_timestamp: bool,
        no_time_code: VerificationError,
        v: &mut Verdict<'_>,
    ) {
        let error = match state {
            TimeValidity::Valid | TimeValidity::ValidTimestamped => return,
            TimeValidity::NotYetValid if self.clock_suspect => {
                v.warn(ValidityWarning::NotYetValidClockSuspect);
                return;
            }
            TimeValidity::Expired | TimeValidity::NotYetValid
                if signing_time.is_none() && any_timestamp =>
            {
                no_time_code
            }
            _ => VerificationError::Expired,
        };
        if self.ctx.policy.expiry_policy == ExpiryPolicy::Ignore {
            v.warn(ValidityWarning::ExpiryIgnored);
            return;
        }
        v.fail_unless(error, IgnoreFlag::IgnoreExpiry);
    }
}

fn signer_issue(
    sig: &SignatureInfo,
    signer: Option<&SignerTrust>,
    failures: &[VerificationError],
    timestamps: &[TimestampInfo],
    now: i64,
) -> Option<SignerIssue> {
    let signer = signer.filter(|s| s.trusted && sig.status.is_valid())?;
    if failures.contains(&VerificationError::Revoked) {
        return Some(SignerIssue::RevokedChain);
    }
    let leaf = signer.chain.as_ref()?.leaf_cert()?;
    if now <= leaf.not_after
        || sig.warnings.iter().any(|w| {
            matches!(
                w,
                SignatureWarning::LimitReached | SignatureWarning::WarningsTruncated
            )
        })
    {
        return None;
    }
    for ts in timestamps {
        match ts.status {
            TimestampStatus::NotChecked
            | TimestampStatus::Unsupported(_)
            | TimestampStatus::TsaRevocationUnknown => return None,
            TimestampStatus::Valid
                if ts.earliest()? >= leaf.not_before && ts.latest()? <= leaf.not_after =>
            {
                return None;
            }
            _ => {}
        }
    }
    Some(SignerIssue::ExpiredLeaf)
}

fn periods<'c>(chain: &ChainReport, certs: &[&'c CertSummary]) -> Vec<&'c CertSummary> {
    let take = if chain.full_chain.anchored && certs.len() > 1 {
        certs.len().saturating_sub(1)
    } else {
        certs.len()
    };
    certs.iter().take(take).copied().collect()
}

fn now_state(checked: &[&CertSummary], now: i64) -> TimeValidity {
    if checked.iter().any(|c| now > c.not_after) {
        TimeValidity::Expired
    } else if checked.iter().any(|c| now < c.not_before) {
        TimeValidity::NotYetValid
    } else {
        TimeValidity::Valid
    }
}

/// Maps a non-valid [`SignatureStatus`] to its [`VerificationError`].
#[must_use]
pub fn status_error(status: &SignatureStatus) -> Option<VerificationError> {
    Some(match status {
        SignatureStatus::Valid => return None,
        SignatureStatus::DigestMismatch | SignatureStatus::NonConformantImage => {
            VerificationError::InvalidHash
        }
        SignatureStatus::BadSignature(BadSignature::MessageDigestMismatch) => {
            VerificationError::DigestMismatch
        }
        SignatureStatus::BadSignature(BadSignature::SignerCertificateNotFound) => {
            VerificationError::ChainIncomplete
        }
        SignatureStatus::WeakAlgorithm(_)
        | SignatureStatus::Unsupported(Unsupported::WeakAlgorithm(_)) => {
            VerificationError::WeakHashAlgorithm
        }
        SignatureStatus::Unsupported(
            Unsupported::KeyAlgorithm(_)
            | Unsupported::Curve(_)
            | Unsupported::CurveDigest { .. }
            | Unsupported::KeyAlgorithmMismatch
            | Unsupported::RsaKeySize(_),
        ) => VerificationError::UnsupportedKeyAlgorithm,
        SignatureStatus::Malformed(_) => VerificationError::MalformedSignature,
        _ => VerificationError::Generic,
    })
}
