//! Certificate chain building (as-provided and trust-anchored full chains).

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet, VecDeque};

use serde::Serialize;

use super::asn1::{Asn1Error, Asn1ErrorKind, ObjectId, tag};
use super::crypto::Verified;
use super::eku;
use super::signature::{KeyAlgorithm, SignatureAlgorithm, Unsupported};
use super::x509::{self, Budget, CertSummary, CertificateError, KeyUsage};

/// Longest path built, in certificates (leaf and root included).
pub const MAX_CHAIN_LENGTH: usize = 10;
/// Maximum candidate paths recorded per search.
pub const MAX_CHAIN_PATHS: usize = 8;
/// Maximum untrusted signature checks (self-signatures and untrusted links) per chain build.
pub const MAX_SIGNATURE_CHECKS: usize = 128;
/// Maximum untrusted signature checks across all signatures of one file.
pub const MAX_FILE_SIGNATURE_CHECKS: usize = 512;
/// Maximum downward trust-check signatures per pool (policy/leaf vs. embedded) per chain build.
pub const MAX_TRUST_CHECKS: usize = 4096;
/// Maximum embedded certificates considered by [`build_chain`].
pub const MAX_EMBEDDED_CERTIFICATES: usize = super::MAX_CERTIFICATES;
/// Maximum per-certificate issues recorded per chain build (limit markers kept beyond this).
pub const MAX_CHAIN_ISSUES: usize = 32;

/// A trust anchor from policy or OS store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustAnchor {
    /// Human-readable label for reports.
    pub label: String,
    /// Anchor certificate.
    pub cert: CertSummary,
    /// Origin of the anchor ([`AnchorSource::Policy`] or [`AnchorSource::OsStore`]).
    pub source: AnchorSource,
}

/// Key-binding pin identifying a certificate in [`TrustConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificatePin {
    /// SHA-256 thumbprint in hex (case-insensitive).
    Sha256Thumbprint(String),
    /// TBS hash in hex (case-insensitive), matching own digest or SHA-256.
    TbsHash(String),
}

impl CertificatePin {
    /// Whether this pin matches `cert` (case-insensitive hex comparison).
    #[must_use]
    pub fn matches(&self, cert: &CertSummary) -> bool {
        match self {
            Self::Sha256Thumbprint(t) => cert.sha256_thumbprint.eq_ignore_ascii_case(t),
            Self::TbsHash(h) => super::revocation::tbs_matches(cert, h),
        }
    }
}

/// OS-vendor root's well-known ID keyed by its TBS hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WellKnownRoot {
    /// Well-known root ID used by OS policy schema.
    pub id: u8,
    /// Root TBS hash in lowercase hex (40, 64, 96, or 128 chars).
    pub tbs_hash: String,
}

/// Why a [`WellKnownRoot`] was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WellKnownRootError {
    /// Hash is not 40, 64, 96, or 128 hex characters.
    BadHash,
}

/// Trust anchors, extra intermediates, well-known roots, and basic-constraints exemptions.
#[derive(Debug, Clone, Default)]
pub struct TrustConfig {
    anchors: Vec<TrustAnchor>,
    intermediates: Vec<CertSummary>,
    intermediate_sources: Vec<AnchorSource>,
    well_known_roots: Vec<WellKnownRoot>,
    basic_constraints_exempt: Vec<CertificatePin>,
}

impl TrustConfig {
    /// Empty trust configuration trusting nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a policy trust anchor; returns its index.
    pub fn add_anchor(
        &mut self,
        label: impl Into<String>,
        der: &[u8],
    ) -> Result<usize, CertificateError> {
        self.push_anchor(label.into(), der, AnchorSource::Policy)
    }

    /// Adds a trust anchor from the OS machine root store; returns its index.
    pub fn add_os_store_anchor(
        &mut self,
        label: impl Into<String>,
        der: &[u8],
    ) -> Result<usize, CertificateError> {
        self.push_anchor(label.into(), der, AnchorSource::OsStore)
    }

    fn push_anchor(
        &mut self,
        label: String,
        der: &[u8],
        source: AnchorSource,
    ) -> Result<usize, CertificateError> {
        let cert = CertSummary::from_der(der)?;
        self.anchors.push(TrustAnchor {
            label,
            cert,
            source,
        });
        Ok(self.anchors.len() - 1)
    }

    /// Adds an untrusted policy intermediate certificate; returns its index.
    pub fn add_intermediate(&mut self, der: &[u8]) -> Result<usize, CertificateError> {
        self.push_intermediate(der, AnchorSource::Policy)
    }

    /// Adds an untrusted intermediate from the OS machine intermediate store; returns its index.
    pub fn add_os_store_intermediate(&mut self, der: &[u8]) -> Result<usize, CertificateError> {
        self.push_intermediate(der, AnchorSource::OsStore)
    }

    fn push_intermediate(
        &mut self,
        der: &[u8],
        source: AnchorSource,
    ) -> Result<usize, CertificateError> {
        self.intermediates.push(CertSummary::from_der(der)?);
        self.intermediate_sources.push(source);
        Ok(self.intermediates.len() - 1)
    }

    /// Source of the intermediate at `index`.
    #[must_use]
    pub fn intermediate_source(&self, index: usize) -> Option<AnchorSource> {
        self.intermediate_sources.get(index).copied()
    }

    /// Exempts the certificate matching `pin` from `cA` and `pathLenConstraint` checks when issuing.
    pub fn ignore_basic_constraints(&mut self, pin: CertificatePin) {
        if !self.basic_constraints_exempt.contains(&pin) {
            self.basic_constraints_exempt.push(pin);
        }
    }

    /// Certificates exempted via [`Self::ignore_basic_constraints`].
    #[must_use]
    pub fn basic_constraints_exempt(&self) -> &[CertificatePin] {
        &self.basic_constraints_exempt
    }

    /// Adds a well-known root entry (case-insensitive hex TBS hash).
    pub fn add_well_known_root(
        &mut self,
        id: u8,
        tbs_hash: &str,
    ) -> Result<(), WellKnownRootError> {
        if !matches!(tbs_hash.len(), 40 | 64 | 96 | 128)
            || !tbs_hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(WellKnownRootError::BadHash);
        }
        self.well_known_roots.push(WellKnownRoot {
            id,
            tbs_hash: tbs_hash.to_ascii_lowercase(),
        });
        Ok(())
    }

    /// Configured trust anchors.
    #[must_use]
    pub fn anchors(&self) -> &[TrustAnchor] {
        &self.anchors
    }

    /// Configured extra intermediates.
    #[must_use]
    pub fn intermediates(&self) -> &[CertSummary] {
        &self.intermediates
    }

    /// Configured well-known root table.
    #[must_use]
    pub fn well_known_roots(&self) -> &[WellKnownRoot] {
        &self.well_known_roots
    }

    /// Well-known ID of `cert`, if its TBS hash is in the table.
    #[must_use]
    pub fn well_known_root_id(&self, cert: &CertSummary) -> Option<u8> {
        self.well_known_roots
            .iter()
            .find(|r| {
                cert.tbs_hash.as_deref() == Some(r.tbs_hash.as_str())
                    || cert.tbs_hash_sha256 == r.tbs_hash
            })
            .map(|r| r.id)
    }
}

/// Where a certificate in a [`ChainReport`] came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertOrigin {
    /// Embedded in the signature (index into [`super::SignatureInfo::certs_in_blob`]).
    Embedded(usize),
    /// Intermediate in [`TrustConfig`] (policy or OS store), by index.
    PolicyIntermediate(usize),
    /// Anchor in [`TrustConfig`] (policy or OS store), by index.
    PolicyAnchor(usize),
}

/// Where the anchor reached by a chain came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AnchorSource {
    /// Policy-shipped trust anchor.
    Policy,
    /// Trust anchor read from the OS machine root store.
    OsStore,
    /// Chain reaches no anchor.
    None,
}

/// Anchor reached by a chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnchorRef {
    /// Anchor's index in [`TrustConfig::anchors`].
    pub index: usize,
    /// Anchor's label.
    pub label: String,
    /// Anchor's SHA-256 thumbprint.
    pub sha256_thumbprint: String,
}

/// One certificate entry in a [`ChainReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainCert {
    /// Origin of the certificate.
    pub origin: CertOrigin,
    /// Anchor index when byte-identical to a [`TrustConfig`] anchor.
    pub anchor: Option<usize>,
    /// Parsed certificate summary.
    pub cert: CertSummary,
}

/// One certificate path as indices into [`ChainReport::certificates`], leaf first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainPath {
    /// Certificates from leaf upward, each issued by the next.
    pub certs: Vec<usize>,
    /// Path ends at a trust anchor (full-chain paths only).
    pub anchored: bool,
    /// Path ends at a self-signed certificate or a trust anchor.
    pub complete: bool,
}

/// Diagnostic issue encountered during chain building.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ChainIssue {
    /// Embedded certificate could not be parsed and was skipped.
    UnparseableCertificate {
        /// Index in the signature's embedded certificates.
        embedded: usize,
        /// Parse error.
        error: CertificateError,
    },
    /// Certificate carries an unprocessed critical extension (RFC 5280, 4.2).
    UnhandledCriticalExtension {
        /// Certificate index.
        cert: usize,
        /// Unhandled extension OID.
        oid: ObjectId,
    },
    /// Candidate issuer lacks `basicConstraints` with `cA=true`.
    IssuerNotCa {
        /// Candidate issuer index.
        issuer: usize,
    },
    /// Candidate issuer's `keyUsage` omits `keyCertSign`.
    IssuerKeyUsage {
        /// Candidate issuer index.
        issuer: usize,
    },
    /// Candidate issuer's `pathLenConstraint` is exceeded.
    PathLengthExceeded {
        /// Candidate issuer index.
        issuer: usize,
    },
    /// Child's authority key ID differs from candidate issuer's subject key ID.
    KeyIdMismatch {
        /// Child certificate index.
        child: usize,
        /// Candidate issuer index.
        issuer: usize,
    },
    /// Child signature failed verification against candidate issuer's key.
    SignatureInvalid {
        /// Child certificate index.
        child: usize,
        /// Candidate issuer index.
        issuer: usize,
    },
    /// Child signature could not be checked against candidate issuer's key.
    SignatureUnsupported {
        /// Child certificate index.
        child: usize,
        /// Candidate issuer index.
        issuer: usize,
        /// Reason signature verification is unsupported.
        why: Unsupported,
    },
    /// Path would revisit an already visited certificate.
    Loop {
        /// Revisited certificate index.
        cert: usize,
    },
    /// Path would exceed [`MAX_CHAIN_LENGTH`].
    TooLong,
    /// More than [`MAX_CHAIN_PATHS`] paths exist; extras omitted.
    TooManyPaths,
    /// More than [`MAX_EMBEDDED_CERTIFICATES`] embedded certificates; extras ignored.
    TooManyCertificates,
    /// Signature-check or search-step budget exhausted (fails closed).
    WorkLimitReached,
    /// More than [`MAX_CHAIN_ISSUES`] per-certificate issues; extras dropped.
    IssuesTruncated,
}

/// Built chains and diagnostics for one signer certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainReport {
    /// Deduplicated certificates referenced by paths or issues (signer at index 0).
    pub certificates: Vec<ChainCert>,
    /// Index of the signer certificate.
    pub leaf: usize,
    /// Best embedded-only chain, leaf first.
    pub as_provided: ChainPath,
    /// Other embedded-only paths, best first.
    pub as_provided_alternatives: Vec<ChainPath>,
    /// Embedded intermediates on the full chain, lowest first (excluding leaf and root).
    pub intermediates: Vec<usize>,
    /// Highest embedded non-root certificate on the full chain ("PCA").
    pub pca: Option<usize>,
    /// Self-signed root of the full chain if embedded (or self-signed leaf).
    pub root_as_provided: Option<usize>,
    /// Chosen full chain over embedded and [`TrustConfig`] certificates.
    pub full_chain: ChainPath,
    /// Alternative full paths, best first.
    pub alternatives: Vec<ChainPath>,
    /// Whether the full chain ends at a self-signed certificate or trust anchor.
    pub chain_complete: bool,
    /// Trust anchor reached by the full chain.
    pub anchored_to: Option<AnchorRef>,
    /// Origin of [`Self::anchored_to`].
    pub anchor_source: AnchorSource,
    /// Well-known root ID of the full chain's root, if configured.
    pub well_known_root_id: Option<u8>,
    /// Full-chain issuers that required [`TrustConfig::ignore_basic_constraints`], lowest first.
    pub basic_constraints_ignored: Vec<usize>,
    /// Full-chain certificates whose validity exceeds their issuer's, lowest first.
    pub time_nesting_violations: Vec<usize>,
    /// Diagnostic issues encountered while building chains.
    pub issues: Vec<ChainIssue>,
}

impl ChainReport {
    /// Certificate at `index` in [`Self::certificates`].
    #[must_use]
    pub fn cert(&self, index: usize) -> Option<&CertSummary> {
        self.certificates.get(index).map(|c| &c.cert)
    }

    /// Signer certificate.
    #[must_use]
    pub fn leaf_cert(&self) -> Option<&CertSummary> {
        self.cert(self.leaf)
    }

    /// PCA certificate.
    #[must_use]
    pub fn pca_cert(&self) -> Option<&CertSummary> {
        self.pca.and_then(|i| self.cert(i))
    }

    /// As-provided root certificate.
    #[must_use]
    pub fn root_cert(&self) -> Option<&CertSummary> {
        self.root_as_provided.and_then(|i| self.cert(i))
    }

    /// Certificates of the full chain, leaf first.
    pub fn full_chain_certs(&self) -> impl Iterator<Item = &CertSummary> {
        self.full_chain.certs.iter().filter_map(|i| self.cert(*i))
    }

    /// Whether the signer certificate's `extKeyUsage` lists `eku`.
    #[must_use]
    pub fn leaf_has_eku(&self, eku: &ObjectId) -> bool {
        self.leaf_cert().is_some_and(|c| c.has_eku(eku))
    }

    /// Whether `eku` is listed by the leaf and permitted by every issuer above it.
    #[must_use]
    pub fn chain_has_eku(&self, eku: &ObjectId) -> bool {
        self.leaf_has_eku(eku) && self.full_chain_certs().skip(1).all(|c| c.permits_eku(eku))
    }

    /// Whether every certificate in the full chain permits the Code Signing EKU.
    #[must_use]
    pub fn permits_code_signing(&self) -> bool {
        let cs = eku::CODE_SIGNING.id();
        self.full_chain_certs().all(|c| c.permits_eku(&cs))
    }

    /// Whether every key in the full chain meets `min_rsa_bits` (RSA) or `min_ec_bits` (EC).
    #[must_use]
    pub fn meets_min_key_bits(&self, min_rsa_bits: u32, min_ec_bits: u32) -> bool {
        self.full_chain_certs()
            .all(|c| match (&c.public_key_alg, c.key_bits) {
                (KeyAlgorithm::Rsa, Some(bits)) => bits >= min_rsa_bits,
                (KeyAlgorithm::Ec(_), Some(bits)) => bits >= min_ec_bits,
                _ => false,
            })
    }

    /// Whether every non-self-signed, non-anchor certificate signature on the full chain is in `allowed`.
    #[must_use]
    pub fn cert_sig_algs_allowed(&self, allowed: &[SignatureAlgorithm]) -> bool {
        let last = self.full_chain.certs.len().saturating_sub(1);
        self.full_chain_certs()
            .enumerate()
            .filter(|(pos, c)| !c.is_self_signed && !(self.full_chain.anchored && *pos == last))
            .all(|(_, c)| allowed.contains(&c.sig_alg))
    }
}

struct Node<'a> {
    cert: &'a CertSummary,
    origin: CertOrigin,
    anchor: Option<usize>,
    from_policy: bool,
    bc_exempt: bool,
}

/// Builds as-provided and full chains for `certs[signer]` against `config`.
pub fn build_chain(
    certs: &[Vec<u8>],
    signer: usize,
    config: &TrustConfig,
) -> Result<ChainReport, CertificateError> {
    build_chain_within(
        certs,
        signer,
        config,
        &mut Budget::new(MAX_SIGNATURE_CHECKS),
    )
}

pub(crate) fn build_chain_within(
    certs: &[Vec<u8>],
    signer: usize,
    config: &TrustConfig,
    file_budget: &mut Budget,
) -> Result<ChainReport, CertificateError> {
    let mut issues = Issues::default();
    let anchors_by_tp: HashMap<&str, usize> = config
        .anchors
        .iter()
        .enumerate()
        .map(|(i, a)| (a.cert.sha256_thumbprint.as_str(), i))
        .rev()
        .collect();

    let leaf_der = certs.get(signer).ok_or(CertificateError::Asn1(Asn1Error {
        kind: Asn1ErrorKind::Missing {
            expected: tag::SEQUENCE,
        },
        offset: 0,
    }))?;
    let mut parse_budget = Budget::new(file_budget.left().min(MAX_SIGNATURE_CHECKS));
    let leaf_summary = match x509::parse_within(leaf_der, &mut parse_budget) {
        Ok(c) => c,
        Err(e) => {
            file_budget.absorb(&parse_budget);
            return Err(e);
        }
    };
    let mut embedded = vec![(signer, leaf_summary)];
    let mut tried = 1_usize;
    for (i, der) in certs.iter().enumerate() {
        if i == signer {
            continue;
        }
        if tried >= MAX_EMBEDDED_CERTIFICATES {
            issues.push(ChainIssue::TooManyCertificates);
            break;
        }
        tried += 1;
        match x509::parse_within(der, &mut parse_budget) {
            Ok(c) => embedded.push((i, c)),
            Err(error) => issues.push(ChainIssue::UnparseableCertificate { embedded: i, error }),
        }
    }

    let anchor_of = |c: &CertSummary| anchors_by_tp.get(c.sha256_thumbprint.as_str()).copied();
    let policy_tps: HashSet<&str> = config
        .intermediates
        .iter()
        .chain(config.anchors.iter().map(|a| &a.cert))
        .map(|c| c.sha256_thumbprint.as_str())
        .collect();
    let exempt = |c: &CertSummary| config.basic_constraints_exempt.iter().any(|p| p.matches(c));

    let (mut pool, mut seen, mut embedded_count) = (Vec::new(), HashSet::new(), 0);
    let embedded_iter = embedded.iter().map(|(i, c)| {
        (
            c,
            CertOrigin::Embedded(*i),
            anchor_of(c),
            policy_tps.contains(c.sha256_thumbprint.as_str()),
        )
    });
    let inter_iter = config
        .intermediates
        .iter()
        .enumerate()
        .map(|(i, c)| (c, CertOrigin::PolicyIntermediate(i), anchor_of(c), true));
    let anchor_iter = config
        .anchors
        .iter()
        .enumerate()
        .map(|(i, a)| (&a.cert, CertOrigin::PolicyAnchor(i), Some(i), true));
    for (cert, origin, anchor, from_policy) in embedded_iter.chain(inter_iter).chain(anchor_iter) {
        if seen.insert(cert.sha256_thumbprint.as_str()) {
            if matches!(origin, CertOrigin::Embedded(_)) {
                embedded_count += 1;
            }
            pool.push(Node {
                cert,
                origin,
                anchor,
                from_policy,
                bc_exempt: exempt(cert),
            });
        }
    }
    let leaf = 0;
    file_budget.absorb(&parse_budget);

    let mut search = Search::new(&pool, &mut issues);
    let (mut trust_budget, mut embedded_trust_budget) =
        (Budget::new(MAX_TRUST_CHECKS), Budget::new(MAX_TRUST_CHECKS));
    search.mark_trusted(leaf, &mut trust_budget, &mut embedded_trust_budget);
    let anchored_paths = search.run(leaf, pool.len(), Mode::Trusted, &mut trust_budget);
    let mut budget = Budget::new(
        file_budget
            .left()
            .min(MAX_SIGNATURE_CHECKS.saturating_sub(parse_budget.used())),
    );
    search.relax = false;
    let provided_paths = search.run(leaf, embedded_count, Mode::Untrusted, &mut budget);
    search.relax = true;
    let full_anchored = !anchored_paths.is_empty();
    let full_paths = if full_anchored {
        anchored_paths
    } else {
        search.run(leaf, pool.len(), Mode::Untrusted, &mut budget)
    };
    drop(search);
    file_budget.absorb(&budget);
    if budget.exhausted
        || trust_budget.exhausted
        || embedded_trust_budget.exhausted
        || parse_budget.exhausted
    {
        issues.push(ChainIssue::WorkLimitReached);
    }

    let trivial = || vec![leaf];
    let (provided, full) = (
        rank(provided_paths, &pool, false),
        rank(full_paths, &pool, full_anchored),
    );

    let (mut out, mut map) = (Vec::new(), HashMap::new());
    let mut index_of = |p: usize, out: &mut Vec<ChainCert>| -> usize {
        *map.entry(p).or_insert_with(|| {
            if let Some(n) = pool.get(p) {
                out.push(ChainCert {
                    origin: n.origin,
                    anchor: n.anchor,
                    cert: n.cert.clone(),
                });
            }
            out.len().saturating_sub(1)
        })
    };
    for p in 0..embedded_count {
        index_of(p, &mut out);
    }
    let mut to_path = |path: &[usize], out: &mut Vec<ChainCert>, with_anchor: bool| {
        let certs = path.iter().map(|p| index_of(*p, out)).collect();
        let (anchored, complete) = path_state(path, &pool, with_anchor);
        ChainPath {
            certs,
            anchored,
            complete,
        }
    };
    let mut provided_iter = provided.into_iter();
    let as_provided = to_path(
        &provided_iter.next().unwrap_or_else(trivial),
        &mut out,
        false,
    );
    let as_provided_alternatives = provided_iter
        .map(|p| to_path(&p, &mut out, false))
        .collect();
    let mut full_iter = full.into_iter();
    let full_chain = to_path(
        &full_iter.next().unwrap_or_else(trivial),
        &mut out,
        full_anchored,
    );
    let alternatives = full_iter
        .map(|p| to_path(&p, &mut out, full_anchored))
        .collect();
    let issue_list = issues
        .list
        .into_iter()
        .map(|i| remap(i, &mut |p| index_of(p, &mut out)))
        .collect();

    let embedded_prefix: Vec<usize> = full_chain
        .certs
        .iter()
        .copied()
        .take_while(|i| {
            out.get(*i)
                .is_some_and(|c| matches!(c.origin, CertOrigin::Embedded(_)))
        })
        .collect();
    let prefix_is_whole = embedded_prefix.len() == full_chain.certs.len();
    let anchored = full_chain.anchored;
    let root_as_provided = embedded_prefix
        .last()
        .copied()
        .filter(|t| prefix_is_whole && out.get(*t).is_some_and(|c| is_root(c, anchored)));
    let below_root = embedded_prefix
        .len()
        .saturating_sub(usize::from(root_as_provided.is_some()));
    let intermediates = embedded_prefix
        .get(1..below_root)
        .unwrap_or_default()
        .to_vec();
    let pca = intermediates.last().copied();

    let top = full_chain.certs.last().and_then(|t| out.get(*t));
    let anchored_to = if full_chain.anchored {
        top.and_then(|c| c.anchor)
            .and_then(|i| config.anchors.get(i).map(|a| (i, a)))
            .map(|(index, a)| AnchorRef {
                index,
                label: a.label.clone(),
                sha256_thumbprint: a.cert.sha256_thumbprint.clone(),
            })
    } else {
        None
    };
    let well_known_root_id = top
        .filter(|c| full_chain.complete && (is_root(c, anchored) || c.anchor.is_some()))
        .and_then(|c| config.well_known_root_id(&c.cert));
    let basic_constraints_ignored = relaxed_issuers(&full_chain, &out, anchored, config);
    let time_nesting_violations = full_chain
        .certs
        .windows(2)
        .filter_map(|pair| match pair {
            [child, issuer] => {
                let (c, i) = (&out.get(*child)?.cert, &out.get(*issuer)?.cert);
                (c.not_before < i.not_before || c.not_after > i.not_after).then_some(*child)
            }
            _ => None,
        })
        .collect();

    Ok(ChainReport {
        leaf,
        pca,
        root_as_provided,
        intermediates,
        chain_complete: full_chain.complete,
        anchor_source: anchored_to
            .as_ref()
            .and_then(|a| config.anchors.get(a.index))
            .map_or(AnchorSource::None, |a| a.source),
        anchored_to,
        well_known_root_id,
        basic_constraints_ignored,
        time_nesting_violations,
        as_provided,
        as_provided_alternatives,
        full_chain,
        alternatives,
        issues: issue_list,
        certificates: out,
    })
}

fn relaxed_issuers(
    chain: &ChainPath,
    certs: &[ChainCert],
    anchored: bool,
    config: &TrustConfig,
) -> Vec<usize> {
    let mut out = Vec::new();
    for (pos, &issuer) in chain.certs.iter().enumerate().skip(1) {
        let Some(node) = certs.get(issuer) else {
            continue;
        };
        let cert = &node.cert;
        if !config
            .basic_constraints_exempt
            .iter()
            .any(|p| p.matches(cert))
        {
            continue;
        }
        let legacy_anchor = anchored && node.anchor.is_some() && cert.version < 3;
        let is_ca = cert.basic_constraints.map_or(legacy_anchor, |bc| bc.ca);
        let below = chain
            .certs
            .iter()
            .take(pos)
            .skip(1)
            .filter_map(|i| certs.get(*i))
            .filter(|c| c.cert.subject.der != c.cert.issuer.der)
            .count();
        let path_exceeded = cert
            .basic_constraints
            .and_then(|bc| bc.path_len)
            .is_some_and(|max| u32::try_from(below).unwrap_or(u32::MAX) > max);
        if !is_ca || path_exceeded {
            out.push(issuer);
        }
    }
    out
}

fn is_root(c: &ChainCert, anchored: bool) -> bool {
    c.cert.is_self_signed
        || (anchored && c.anchor.is_some() && c.cert.subject.der == c.cert.issuer.der)
}

fn remap(issue: ChainIssue, f: &mut impl FnMut(usize) -> usize) -> ChainIssue {
    match issue {
        ChainIssue::UnhandledCriticalExtension { cert, oid } => {
            ChainIssue::UnhandledCriticalExtension { cert: f(cert), oid }
        }
        ChainIssue::IssuerNotCa { issuer } => ChainIssue::IssuerNotCa { issuer: f(issuer) },
        ChainIssue::IssuerKeyUsage { issuer } => ChainIssue::IssuerKeyUsage { issuer: f(issuer) },
        ChainIssue::PathLengthExceeded { issuer } => {
            ChainIssue::PathLengthExceeded { issuer: f(issuer) }
        }
        ChainIssue::KeyIdMismatch { child, issuer } => ChainIssue::KeyIdMismatch {
            child: f(child),
            issuer: f(issuer),
        },
        ChainIssue::SignatureInvalid { child, issuer } => ChainIssue::SignatureInvalid {
            child: f(child),
            issuer: f(issuer),
        },
        ChainIssue::SignatureUnsupported { child, issuer, why } => {
            ChainIssue::SignatureUnsupported {
                child: f(child),
                issuer: f(issuer),
                why,
            }
        }
        ChainIssue::Loop { cert } => ChainIssue::Loop { cert: f(cert) },
        other => other,
    }
}

fn path_state(path: &[usize], pool: &[Node<'_>], with_anchor: bool) -> (bool, bool) {
    let top = path.last().and_then(|p| pool.get(*p));
    let anchored = with_anchor && top.is_some_and(|n| n.anchor.is_some());
    let complete = anchored || top.is_some_and(|n| n.cert.is_self_signed);
    (anchored, complete)
}

fn path_key(
    path: &[usize],
    pool: &[Node<'_>],
    with_anchor: bool,
) -> (bool, bool, bool, usize, Vec<usize>) {
    let (anchored, complete) = path_state(path, pool, with_anchor);
    let cs = eku::CODE_SIGNING.id();
    let permits = path
        .iter()
        .filter_map(|p| pool.get(*p))
        .all(|n| n.cert.permits_eku(&cs));
    (!anchored, !complete, !permits, path.len(), path.to_vec())
}

fn rank(mut paths: Vec<Vec<usize>>, pool: &[Node<'_>], with_anchor: bool) -> Vec<Vec<usize>> {
    paths.sort_by_cached_key(|p| path_key(p, pool, with_anchor));
    paths
}

#[derive(Default)]
struct Issues {
    list: Vec<ChainIssue>,
}

impl Issues {
    fn push(&mut self, issue: ChainIssue) {
        if self.list.contains(&issue) {
            return;
        }
        let marker = matches!(
            issue,
            ChainIssue::TooLong
                | ChainIssue::TooManyPaths
                | ChainIssue::TooManyCertificates
                | ChainIssue::WorkLimitReached
        );
        if marker || self.list.len() < MAX_CHAIN_ISSUES {
            self.list.push(issue);
        } else if !self.list.contains(&ChainIssue::IssuesTruncated) {
            self.list.push(ChainIssue::IssuesTruncated);
        }
    }
}

const MAX_SEARCH_STEPS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MayIssue {
    No,
    Yes,
    Relaxed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Trusted,
    Untrusted,
}

struct Search<'p, 'i> {
    pool: &'p [Node<'p>],
    by_subject: HashMap<&'p [u8], Vec<usize>>,
    by_issuer: HashMap<&'p [u8], Vec<usize>>,
    verified: HashMap<(usize, &'p str), bool>,
    trusted: Vec<bool>,
    steps: usize,
    issues: &'i mut Issues,
    relax: bool,
    paths: Vec<Vec<usize>>,
    limit: usize,
    mode: Mode,
}

impl<'p, 'i> Search<'p, 'i> {
    fn new(pool: &'p [Node<'p>], issues: &'i mut Issues) -> Self {
        let mut by_subject: HashMap<&'p [u8], Vec<usize>> = HashMap::new();
        let mut by_issuer: HashMap<&'p [u8], Vec<usize>> = HashMap::new();
        for (i, node) in pool.iter().enumerate().rev() {
            by_subject
                .entry(node.cert.subject.der.as_slice())
                .or_default()
                .push(i);
            by_issuer
                .entry(node.cert.issuer.der.as_slice())
                .or_default()
                .push(i);
        }
        Self {
            pool,
            by_subject,
            by_issuer,
            verified: HashMap::new(),
            trusted: vec![false; pool.len()],
            steps: 0,
            issues,
            relax: true,
            paths: Vec::new(),
            limit: pool.len(),
            mode: Mode::Untrusted,
        }
    }

    fn usable(&mut self, node: usize) -> bool {
        let Some(n) = self.pool.get(node) else {
            return false;
        };
        if self.mode == Mode::Trusted && n.anchor.is_some() {
            return true;
        }
        let mut ok = true;
        for oid in &n.cert.unhandled_critical_extensions {
            self.issues.push(ChainIssue::UnhandledCriticalExtension {
                cert: node,
                oid: oid.clone(),
            });
            ok = false;
        }
        ok
    }

    fn may_issue(&mut self, issuer: usize) -> MayIssue {
        if !self.usable(issuer) {
            return MayIssue::No;
        }
        let Some(node) = self.pool.get(issuer) else {
            return MayIssue::No;
        };
        let i = node.cert;
        let legacy_anchor = self.mode == Mode::Trusted && node.anchor.is_some() && i.version < 3;
        let is_ca = i.basic_constraints.map_or(legacy_anchor, |bc| bc.ca);
        let answer = match (is_ca, node.bc_exempt && self.relax) {
            (true, _) => MayIssue::Yes,
            (false, true) => MayIssue::Relaxed,
            (false, false) => {
                self.issues.push(ChainIssue::IssuerNotCa { issuer });
                return MayIssue::No;
            }
        };
        if i.key_usage
            .is_some_and(|ku| !ku.contains(KeyUsage::KEY_CERT_SIGN))
        {
            self.issues.push(ChainIssue::IssuerKeyUsage { issuer });
            return MayIssue::No;
        }
        answer
    }

    fn key_ids_agree(&mut self, child: usize, issuer: usize) -> bool {
        let (Some(c), Some(i)) = (self.pool.get(child), self.pool.get(issuer)) else {
            return false;
        };
        match (&c.cert.authority_key_id, &i.cert.subject_key_id) {
            (Some(aki), Some(ski)) if aki != ski => {
                self.issues
                    .push(ChainIssue::KeyIdMismatch { child, issuer });
                false
            }
            _ => true,
        }
    }

    fn check(&mut self, child: usize, issuer: usize, budget: &mut Budget) -> bool {
        let (Some(c), Some(i)) = (self.pool.get(child), self.pool.get(issuer)) else {
            return false;
        };
        let key = (child, i.cert.spki_sha256.as_str());
        if let Some(ok) = self.verified.get(&key) {
            return *ok;
        }
        if !budget.take() {
            return false;
        }
        let ok = match x509::verify_cert(c.cert, i.cert) {
            Verified::Valid => true,
            Verified::Invalid => {
                self.issues
                    .push(ChainIssue::SignatureInvalid { child, issuer });
                false
            }
            Verified::Unsupported(why) => {
                self.issues
                    .push(ChainIssue::SignatureUnsupported { child, issuer, why });
                false
            }
        };
        self.verified.insert(key, ok);
        ok
    }

    fn reachable_from(&self, leaf: usize) -> Vec<bool> {
        let mut seen = vec![false; self.pool.len()];
        let mut frontier = vec![leaf];
        if let Some(s) = seen.get_mut(leaf) {
            *s = true;
        }
        for _ in 1..MAX_CHAIN_LENGTH {
            let mut next = Vec::new();
            for n in frontier {
                let Some(node) = self.pool.get(n) else {
                    continue;
                };
                for &i in self
                    .by_subject
                    .get(node.cert.issuer.der.as_slice())
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                {
                    if let Some(s) = seen.get_mut(i)
                        && !*s
                    {
                        *s = true;
                        next.push(i);
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
        seen
    }

    fn mark_trusted(
        &mut self,
        leaf: usize,
        policy_budget: &mut Budget,
        embedded_budget: &mut Budget,
    ) {
        self.mode = Mode::Trusted;
        self.limit = self.pool.len();
        let reachable = self.reachable_from(leaf);
        let on_chain = |i: usize| reachable.get(i).copied().unwrap_or(false);
        let mut depth = vec![0_usize; self.pool.len()];
        let mut queue = VecDeque::new();
        for (i, node) in self.pool.iter().enumerate() {
            if node.anchor.is_some() && on_chain(i) {
                if let (Some(t), Some(d)) = (self.trusted.get_mut(i), depth.get_mut(i)) {
                    *t = true;
                    *d = 1;
                }
                queue.push_back(i);
            }
        }
        let (mut policy_steps, mut embedded_steps) = (0_usize, 0_usize);
        while let Some(t) = queue.pop_front() {
            let (Some(node), Some(&d)) = (self.pool.get(t), depth.get(t)) else {
                continue;
            };
            if d >= MAX_CHAIN_LENGTH {
                continue;
            }
            let mut children: Vec<usize> = self
                .by_issuer
                .get(node.cert.subject.der.as_slice())
                .map(|v| {
                    v.iter()
                        .copied()
                        .filter(|c| {
                            *c != t
                                && on_chain(*c)
                                && self.pool.get(*c).is_some_and(|n| n.anchor.is_none())
                        })
                        .collect()
                })
                .unwrap_or_default();
            children.sort_by_key(|c| (!self.privileged(*c, leaf), *c));
            if children.is_empty() || self.may_issue(t) == MayIssue::No {
                continue;
            }
            for c in children {
                let privileged = self.privileged(c, leaf);
                let (steps, budget) = if privileged {
                    (&mut policy_steps, &mut *policy_budget)
                } else {
                    (&mut embedded_steps, &mut *embedded_budget)
                };
                if *steps >= MAX_SEARCH_STEPS {
                    budget.exhausted = true;
                    if privileged {
                        return;
                    }
                    break;
                }
                *steps += 1;
                if !self.key_ids_agree(c, t) || !self.usable(c) {
                    continue;
                }
                let ok = self.check(c, t, budget);
                let newly = !self.trusted.get(c).copied().unwrap_or(true);
                if ok && newly {
                    if let (Some(tc), Some(dc)) = (self.trusted.get_mut(c), depth.get_mut(c)) {
                        *tc = true;
                        *dc = d + 1;
                    }
                    queue.push_back(c);
                }
            }
        }
    }

    fn privileged(&self, node: usize, leaf: usize) -> bool {
        node == leaf || self.pool.get(node).is_some_and(|n| n.from_policy)
    }

    fn run(
        &mut self,
        leaf: usize,
        limit: usize,
        mode: Mode,
        budget: &mut Budget,
    ) -> Vec<Vec<usize>> {
        self.limit = limit;
        self.mode = mode;
        self.paths.clear();
        self.steps = 0;
        let mut path = vec![leaf];
        if self.usable(leaf) {
            self.extend(&mut path, budget);
        }
        std::mem::take(&mut self.paths)
    }

    fn record(&mut self, path: &[usize]) {
        let anchored = self.mode == Mode::Trusted;
        if anchored
            && !path
                .last()
                .and_then(|t| self.pool.get(*t))
                .is_some_and(|n| n.anchor.is_some())
        {
            return;
        }
        let key = |p: &[usize]| path_key(p, self.pool, anchored);
        if self.paths.len() < MAX_CHAIN_PATHS {
            self.paths.push(path.to_vec());
            return;
        }
        self.issues.push(ChainIssue::TooManyPaths);
        let worst = self
            .paths
            .iter()
            .enumerate()
            .max_by_key(|(_, p)| key(p))
            .map(|(i, p)| (i, key(p)));
        if let Some((i, worst_key)) = worst
            && key(path) < worst_key
            && let Some(slot) = self.paths.get_mut(i)
        {
            *slot = path.to_vec();
        }
    }

    fn extend(&mut self, path: &mut Vec<usize>, budget: &mut Budget) {
        let Some(&top) = path.last() else { return };
        let Some(node) = self.pool.get(top) else {
            return;
        };
        let stop = match self.mode {
            Mode::Trusted => node.anchor.is_some(),
            Mode::Untrusted => node.cert.is_self_signed,
        };
        if stop {
            self.record(path);
            return;
        }
        let trusted_only = self.mode == Mode::Trusted;
        let candidates: Vec<usize> = self
            .by_subject
            .get(node.cert.issuer.der.as_slice())
            .map(|v| {
                v.iter()
                    .copied()
                    .filter(|c| {
                        *c != top
                            && *c < self.limit
                            && (!trusted_only || self.trusted.get(*c).copied().unwrap_or(false))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut extended = false;
        for issuer in candidates {
            if self.steps >= MAX_SEARCH_STEPS {
                budget.exhausted = true;
                break;
            }
            self.steps += 1;
            if path.contains(&issuer) {
                self.issues.push(ChainIssue::Loop { cert: issuer });
                continue;
            }
            if path.len() >= MAX_CHAIN_LENGTH {
                self.issues.push(ChainIssue::TooLong);
                continue;
            }
            if !self.link(path, issuer, budget) {
                continue;
            }
            extended = true;
            path.push(issuer);
            self.extend(path, budget);
            path.pop();
        }
        if !extended {
            self.record(path);
        }
    }

    fn link(&mut self, path: &[usize], issuer: usize, budget: &mut Budget) -> bool {
        let Some(&child) = path.last() else {
            return false;
        };
        if !self.key_ids_agree(child, issuer) || self.may_issue(issuer) == MayIssue::No {
            return false;
        }
        if let Some(max) = self
            .pool
            .get(issuer)
            .and_then(|n| n.cert.basic_constraints)
            .and_then(|b| b.path_len)
        {
            let below = path
                .iter()
                .skip(1)
                .filter_map(|p| self.pool.get(*p))
                .filter(|n| n.cert.subject.der != n.cert.issuer.der)
                .count();
            let exempt = self.relax && self.pool.get(issuer).is_some_and(|n| n.bc_exempt);
            if u32::try_from(below).unwrap_or(u32::MAX) > max && !exempt {
                self.issues.push(ChainIssue::PathLengthExceeded { issuer });
                return false;
            }
        }
        match self.mode {
            Mode::Trusted => self
                .pool
                .get(issuer)
                .and_then(|i| self.verified.get(&(child, i.cert.spki_sha256.as_str())))
                .copied()
                .unwrap_or(false),
            Mode::Untrusted => self.check(child, issuer, budget),
        }
    }
}
