//! Diagnostic cross-check comparing Rust signature results with OS trust API verdicts (#48).

#![forbid(unsafe_code)]

use super::signature::{
    InvalidReason, SignatureKind, SignatureReport, SignatureStatus, SigningState,
};

/// Maximum signatures queried from the OS backend for one file.
pub const MAX_OS_SIGNATURES: u32 = 32;

macro_rules! define_codes {
    (
        broken: [ $( $b_name:ident = $b_val:expr ),* $(,)? ],
        chain: [ $( $c_name:ident = $c_val:expr ),* $(,)? ],
    ) => {
        /// OS `HRESULT` codes (unsigned bits) known to [`classify`].
        pub mod code {
            /// Success: signature verified and chain trusted.
            pub const S_OK: u32 = 0;
            /// `TRUST_E_NOSIGNATURE`.
            pub const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
            /// First `CRYPT_E_ASN1_*` code.
            pub const CRYPT_E_ASN1_FIRST: u32 = 0x8009_3100;
            /// Last `CRYPT_E_ASN1_*` code.
            pub const CRYPT_E_ASN1_LAST: u32 = 0x8009_32FF;
            $( #[doc = concat!("`", stringify!($b_name), "`.")] pub const $b_name: u32 = $b_val; )*
            $( #[doc = concat!("`", stringify!($c_name), "`.")] pub const $c_name: u32 = $c_val; )*
        }

        /// Classifies an OS trust-verification result code.
        #[must_use]
        pub const fn classify(code: u32) -> OsVerdict {
            match code {
                code::S_OK => OsVerdict::Trusted,
                code::TRUST_E_NOSIGNATURE => OsVerdict::NoSignature,
                $( code::$b_name )|* | code::CRYPT_E_ASN1_FIRST..=code::CRYPT_E_ASN1_LAST => OsVerdict::Broken,
                $( code::$c_name )|* => OsVerdict::ChainNotTrusted,
                _ => OsVerdict::Unclassified,
            }
        }
    };
}

define_codes! {
    broken: [
        TRUST_E_BAD_DIGEST = 0x8009_6010,
        TRUST_E_NO_SIGNER_CERT = 0x8009_6002,
        TRUST_E_MALFORMED_SIGNATURE = 0x8009_6011,
        CRYPT_E_HASH_VALUE = 0x8009_1007,
        NTE_BAD_SIGNATURE = 0x8009_0006,
        CRYPT_E_BAD_MSG = 0x8009_200D,
        CRYPT_E_BAD_ENCODE = 0x8009_2002,
        CRYPT_E_UNKNOWN_ALGO = 0x8009_1002,
        CRYPT_E_INVALID_MSG_TYPE = 0x8009_1004,
        CRYPT_E_UNEXPECTED_ENCODING = 0x8009_1005,
        CRYPT_E_AUTH_ATTR_MISSING = 0x8009_1006,
        CRYPT_E_SIGNER_NOT_FOUND = 0x8009_100E,
        CRYPT_E_ATTRIBUTES_MISSING = 0x8009_100F,
        CRYPT_E_UNEXPECTED_MSG_TYPE = 0x8009_200A,
        CRYPT_E_NO_SIGNER = 0x8009_200E,
        NTE_BAD_DATA = 0x8009_0005,
        NTE_BAD_ALGID = 0x8009_0008,
        NTE_BAD_PUBLIC_KEY = 0x8009_0015,
        CERT_E_MALFORMED = 0x800B_0108,
        DIGSIG_E_ENCODE = 0x800B_0005,
        DIGSIG_E_DECODE = 0x800B_0006,
        DIGSIG_E_EXTENSIBILITY = 0x800B_0007,
        DIGSIG_E_CRYPTO = 0x800B_0008,
    ],
    chain: [
        TRUST_E_TIME_STAMP = 0x8009_6005,
        TRUST_E_COUNTER_SIGNER = 0x8009_6003,
        CERT_E_EXPIRED = 0x800B_0101,
        CERT_E_VALIDITYPERIODNESTING = 0x800B_0102,
        CERT_E_PURPOSE = 0x800B_0106,
        CERT_E_UNTRUSTEDROOT = 0x800B_0109,
        CERT_E_CHAINING = 0x800B_010A,
        CERT_E_REVOKED = 0x800B_010C,
        CERT_E_UNTRUSTEDTESTROOT = 0x800B_010D,
        CERT_E_REVOCATION_FAILURE = 0x800B_010E,
        CERT_E_WRONG_USAGE = 0x800B_0110,
        TRUST_E_EXPLICIT_DISTRUST = 0x800B_0111,
        CERT_E_UNTRUSTEDCA = 0x800B_0112,
        TRUST_E_CERT_SIGNATURE = 0x8009_6004,
        TRUST_E_BASIC_CONSTRAINTS = 0x8009_6019,
        CRYPT_E_REVOKED = 0x8009_2010,
        CRYPT_E_NO_REVOCATION_CHECK = 0x8009_2012,
        CRYPT_E_REVOCATION_OFFLINE = 0x8009_2013,
    ],
}

/// What an OS result code indicates about the signature itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OsVerdict {
    /// Signature verified and OS trusts its chain.
    Trusted,
    /// Signature intact, but OS rejected its chain, policy, or timestamp.
    ChainNotTrusted,
    /// Digest, signature, algorithm, certificate, or encoding failed.
    Broken,
    /// OS found no signature.
    NoSignature,
    /// Unclassified OS result code.
    Unclassified,
}

impl OsVerdict {
    /// `Some(true)` if intact, `Some(false)` if broken/absent, `None` if unclassified.
    #[must_use]
    pub const fn accepts(self) -> Option<bool> {
        match self {
            Self::Trusted | Self::ChainNotTrusted => Some(true),
            Self::Broken | Self::NoSignature => Some(false),
            Self::Unclassified => None,
        }
    }
}

/// OS result for one signature index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OsSignatureResult {
    /// OS signature index (0 primary, 1+ direct secondary).
    pub index: u32,
    /// Unsigned `HRESULT` bits.
    pub code: u32,
}

impl OsSignatureResult {
    /// [`classify`] of [`Self::code`].
    #[must_use]
    pub const fn verdict(&self) -> OsVerdict {
        classify(self.code)
    }
}

/// OS trust results for one file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OsTrustResult {
    /// Per-signature OS results by index.
    pub signatures: Vec<OsSignatureResult>,
    /// Number of secondary signatures reported by the OS.
    pub secondary_count: u32,
    /// Whether the secondary signature count exceeded [`MAX_OS_SIGNATURES`].
    pub truncated: bool,
}

/// Comparison outcome for one signature index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// Both sides agree on validity or absence.
    Agree,
    /// OS accepts the signature while Rust rejects it.
    OsAcceptsRustRejects,
    /// Rust accepts the signature while OS rejects it.
    RustAcceptsOsRejects,
    /// OS reported a signature absent from the Rust report.
    OnlyOs,
    /// Rust reported a signature absent from the OS results.
    OnlyRust,
    /// OS code is unclassified.
    NotComparable,
}

/// One compared pair at an OS signature index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    /// OS signature index.
    pub os_index: u32,
    /// Matching index in [`SignatureReport::signatures`], if present.
    pub signature: Option<usize>,
    /// Rust signature status, if present.
    pub rust_status: Option<SignatureStatus>,
    /// OS signature result, if present.
    pub os: Option<OsSignatureResult>,
    /// Comparison outcome.
    pub outcome: Outcome,
}

/// Diagnostic result of [`cross_check`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CrossCheck {
    /// Per-index comparisons in index order.
    pub comparisons: Vec<Comparison>,
    /// Count of direct secondary signatures in the Rust report.
    pub rust_secondary_count: usize,
    /// Whether OS and Rust secondary signature counts disagree.
    pub secondary_count_differs: bool,
}

impl CrossCheck {
    /// Whether every comparison is [`Outcome::Agree`] and secondary counts match.
    #[must_use]
    pub fn agrees(&self) -> bool {
        !self.secondary_count_differs
            && self.comparisons.iter().all(|c| c.outcome == Outcome::Agree)
    }

    /// Comparisons where OS and Rust disagree.
    pub fn disagreements(&self) -> impl Iterator<Item = &Comparison> {
        self.comparisons
            .iter()
            .filter(|c| !matches!(c.outcome, Outcome::Agree | Outcome::NotComparable))
    }

    /// Comparisons with an unclassified OS code.
    pub fn not_comparable(&self) -> impl Iterator<Item = &Comparison> {
        self.comparisons
            .iter()
            .filter(|c| c.outcome == Outcome::NotComparable)
    }

    /// Comparisons where Rust accepts a signature the OS rejects.
    pub fn rust_accepts_os_rejects(&self) -> impl Iterator<Item = &Comparison> {
        self.comparisons
            .iter()
            .filter(|c| c.outcome == Outcome::RustAcceptsOsRejects)
    }
}

fn os_view(report: &SignatureReport) -> Vec<usize> {
    let Some(primary) = report
        .signatures
        .iter()
        .position(|s| s.kind == SignatureKind::Embedded)
    else {
        return Vec::new();
    };
    let mut view = vec![primary];
    view.extend(
        report
            .signatures
            .iter()
            .enumerate()
            .filter(|(_, s)| s.kind == SignatureKind::Nested && s.parent == Some(primary))
            .map(|(i, _)| i),
    );
    view
}

fn table_unreadable(report: &SignatureReport) -> bool {
    matches!(
        report.signing_state,
        SigningState::Invalid(InvalidReason::CertificateTable(_))
    )
}

/// Compares OS verification results with `report` without modifying `report`.
#[must_use]
pub fn cross_check(report: &SignatureReport, os: &OsTrustResult) -> CrossCheck {
    let view = os_view(report);
    let rust_secondary_count = view.len().saturating_sub(1);
    let os_unsigned = os
        .signatures
        .iter()
        .find(|r| r.index == 0)
        .is_some_and(|r| r.verdict() == OsVerdict::NoSignature);
    let mut out = CrossCheck {
        comparisons: Vec::new(),
        rust_secondary_count,
        secondary_count_differs: !os_unsigned
            && !os.truncated
            && usize::try_from(os.secondary_count).ok() != Some(rust_secondary_count),
    };
    let os_max = os.signatures.iter().map(|r| r.index).max();
    let rust_max = u32::try_from(view.len())
        .ok()
        .and_then(|n| n.checked_sub(1));
    let Some(last) = os_max.max(rust_max) else {
        return out;
    };
    for os_index in 0..=last.min(MAX_OS_SIGNATURES - 1) {
        let os_result = os.signatures.iter().find(|r| r.index == os_index).copied();
        let signature = usize::try_from(os_index)
            .ok()
            .and_then(|i| view.get(i))
            .copied();
        let rust_status = signature
            .and_then(|i| report.signatures.get(i))
            .map(|s| s.status.clone());
        let outcome = match (&rust_status, os_result) {
            (None, None) => continue,
            (Some(_), None) => Outcome::OnlyRust,
            (None, Some(r)) => match r.verdict() {
                OsVerdict::NoSignature => Outcome::Agree,
                OsVerdict::Broken if os_index == 0 && table_unreadable(report) => Outcome::Agree,
                OsVerdict::Broken | OsVerdict::Trusted | OsVerdict::ChainNotTrusted => {
                    Outcome::OnlyOs
                }
                OsVerdict::Unclassified => Outcome::NotComparable,
            },
            (Some(status), Some(r)) => match r.verdict().accepts() {
                None => Outcome::NotComparable,
                Some(os_ok) => match (status.is_valid(), os_ok) {
                    (true, true) | (false, false) => Outcome::Agree,
                    (false, true) => Outcome::OsAcceptsRustRejects,
                    (true, false) => Outcome::RustAcceptsOsRejects,
                },
            },
        };
        out.comparisons.push(Comparison {
            os_index,
            signature,
            rust_status,
            os: os_result,
            outcome,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticode::{
        AuthenticodeStatus, BadSignature, CertificateTableError, DigestAlgorithm, ObjectId,
        SignatureError, SignatureInfo, SigningState,
    };

    fn sig(kind: SignatureKind, parent: Option<usize>, status: SignatureStatus) -> SignatureInfo {
        let mut s = crate::authenticode::verify::blank(status);
        s.kind = kind;
        s.parent = parent;
        s.depth = u8::from(parent.is_some());
        s.os_ci_issues.clear();
        s
    }

    fn report(signatures: Vec<SignatureInfo>) -> SignatureReport {
        SignatureReport {
            entries: Vec::new(),
            signatures,
            primary: None,
            signing_state: SigningState::Unsigned,
            tolerate_digest_mismatch: false,
            image_status: AuthenticodeStatus::Conformant,
            warnings: Vec::new(),
        }
    }

    fn os(codes: &[u32], secondary_count: u32) -> OsTrustResult {
        OsTrustResult {
            signatures: codes
                .iter()
                .zip(0..)
                .map(|(&code, index)| OsSignatureResult { index, code })
                .collect(),
            secondary_count,
            truncated: false,
        }
    }

    fn outcomes(c: &CrossCheck) -> Vec<Outcome> {
        c.comparisons.iter().map(|c| c.outcome).collect()
    }

    #[test]
    fn classification() {
        for (c, v) in [
            (code::S_OK, OsVerdict::Trusted),
            (code::CERT_E_UNTRUSTEDROOT, OsVerdict::ChainNotTrusted),
            (code::CERT_E_EXPIRED, OsVerdict::ChainNotTrusted),
            (code::TRUST_E_TIME_STAMP, OsVerdict::ChainNotTrusted),
            (code::TRUST_E_BAD_DIGEST, OsVerdict::Broken),
            (code::NTE_BAD_SIGNATURE, OsVerdict::Broken),
            (0x8009_3102, OsVerdict::Broken),
            (0x8009_3201, OsVerdict::Broken),
            (0x8009_3202, OsVerdict::Broken),
            (code::CERT_E_MALFORMED, OsVerdict::Broken),
            (code::NTE_BAD_ALGID, OsVerdict::Broken),
            (code::CRYPT_E_NO_SIGNER, OsVerdict::Broken),
            (code::DIGSIG_E_CRYPTO, OsVerdict::Broken),
            (code::TRUST_E_NOSIGNATURE, OsVerdict::NoSignature),
            (0x8000_4005, OsVerdict::Unclassified),
            (0x800B_0004, OsVerdict::Unclassified),
            (0x800B_0003, OsVerdict::Unclassified),
            (0x8009_2003, OsVerdict::Unclassified),
        ] {
            assert_eq!(classify(c), v, "{c:#x}");
        }
        for (v, a) in [
            (OsVerdict::Trusted, Some(true)),
            (OsVerdict::ChainNotTrusted, Some(true)),
            (OsVerdict::Broken, Some(false)),
            (OsVerdict::NoSignature, Some(false)),
            (OsVerdict::Unclassified, None),
        ] {
            assert_eq!(v.accepts(), a);
        }
    }

    #[test]
    fn unsigned_and_dual_signed_comparisons() {
        let empty = report(Vec::new());
        let c = cross_check(&empty, &os(&[code::TRUST_E_NOSIGNATURE], 0));
        assert_eq!(outcomes(&c), [Outcome::Agree]);
        assert!(c.agrees());
        let c = cross_check(&empty, &os(&[code::CERT_E_UNTRUSTEDROOT], 0));
        assert_eq!(outcomes(&c), [Outcome::OnlyOs]);
        assert!(!c.agrees());
        let c = cross_check(&empty, &OsTrustResult::default());
        assert!(c.comparisons.is_empty() && c.agrees());

        let dual = report(vec![
            sig(SignatureKind::Embedded, None, SignatureStatus::Valid),
            sig(SignatureKind::Nested, Some(0), SignatureStatus::Valid),
        ]);
        let c = cross_check(&dual, &os(&[code::CERT_E_UNTRUSTEDROOT; 2], 1));
        assert_eq!(outcomes(&c), [Outcome::Agree, Outcome::Agree]);
        assert_eq!(c.comparisons[1].signature, Some(1));
        assert!(c.agrees());

        let c = cross_check(&dual, &os(&[code::S_OK, code::TRUST_E_BAD_DIGEST], 1));
        assert_eq!(
            outcomes(&c),
            [Outcome::Agree, Outcome::RustAcceptsOsRejects]
        );
        assert_eq!(c.rust_accepts_os_rejects().count(), 1);
        assert!(!c.agrees());

        let c = cross_check(&dual, &os(&[code::S_OK], 0));
        assert!(c.secondary_count_differs);
        assert_eq!(outcomes(&c), [Outcome::Agree, Outcome::OnlyRust]);
    }

    #[test]
    fn rust_stricter_unclassified_and_only_os() {
        let c = cross_check(
            &report(vec![sig(
                SignatureKind::Embedded,
                None,
                SignatureStatus::NonConformantImage,
            )]),
            &os(&[code::S_OK], 0),
        );
        assert_eq!(outcomes(&c), [Outcome::OsAcceptsRustRejects]);
        assert_eq!(
            (
                c.disagreements().count(),
                c.rust_accepts_os_rejects().count()
            ),
            (1, 0)
        );

        let bad = report(vec![sig(
            SignatureKind::Embedded,
            None,
            SignatureStatus::BadSignature(BadSignature::SignatureInvalid),
        )]);
        assert_eq!(
            outcomes(&cross_check(&bad, &os(&[code::NTE_BAD_SIGNATURE], 0))),
            [Outcome::Agree]
        );
        let u = cross_check(&bad, &os(&[0x8000_4005], 0));
        assert_eq!(outcomes(&u), [Outcome::NotComparable]);
        assert!(!u.agrees() && u.disagreements().count() == 0 && u.not_comparable().count() == 1);

        let weak = report(vec![sig(
            SignatureKind::Embedded,
            None,
            SignatureStatus::WeakAlgorithm(DigestAlgorithm::Md5),
        )]);
        assert_eq!(
            outcomes(&cross_check(&weak, &os(&[code::TRUST_E_BAD_DIGEST], 0))),
            [Outcome::Agree]
        );

        let c = cross_check(&report(Vec::new()), &os(&[code::TRUST_E_BAD_DIGEST], 0));
        assert_eq!(outcomes(&c), [Outcome::OnlyOs]);
        assert!(!c.agrees());

        let mut unreadable = report(Vec::new());
        unreadable.signing_state = SigningState::Invalid(InvalidReason::CertificateTable(
            CertificateTableError::Malformed { offset: 0 },
        ));
        assert_eq!(
            outcomes(&cross_check(
                &unreadable,
                &os(&[code::TRUST_E_BAD_DIGEST], 0)
            )),
            [Outcome::Agree]
        );

        let mal = report(vec![sig(
            SignatureKind::Embedded,
            None,
            SignatureStatus::Malformed(SignatureError::NotSignedData(ObjectId::from_der(&[1]))),
        )]);
        let c = cross_check(
            &mal,
            &os(&[code::TRUST_E_BAD_DIGEST, code::NTE_BAD_SIGNATURE], 1),
        );
        assert_eq!(outcomes(&c), [Outcome::Agree, Outcome::OnlyOs]);
        assert!(c.secondary_count_differs);

        let mut trunc = os(&[code::TRUST_E_BAD_DIGEST, code::NTE_BAD_SIGNATURE], 40);
        trunc.truncated = true;
        let c = cross_check(&mal, &trunc);
        assert!(!c.secondary_count_differs && !c.agrees());
    }

    #[test]
    fn os_view_bounds_and_truncation() {
        let mut second = sig(SignatureKind::Embedded, None, SignatureStatus::Valid);
        second.entry = 1;
        let r = report(vec![
            sig(SignatureKind::Embedded, None, SignatureStatus::Valid),
            sig(SignatureKind::Nested, Some(0), SignatureStatus::Valid),
            sig(SignatureKind::Nested, Some(1), SignatureStatus::Valid),
            second,
        ]);
        let c = cross_check(&r, &os(&[code::S_OK, code::S_OK], 1));
        assert_eq!(c.rust_secondary_count, 1);
        assert!(
            !c.secondary_count_differs
                && c.agrees()
                && outcomes(&c) == [Outcome::Agree, Outcome::Agree]
        );

        let single = report(vec![sig(
            SignatureKind::Embedded,
            None,
            SignatureStatus::Valid,
        )]);
        let mut res = os(&[code::S_OK], 100);
        res.truncated = true;
        assert!(!cross_check(&single, &res).secondary_count_differs);

        let huge = OsTrustResult {
            signatures: vec![
                OsSignatureResult {
                    index: 0,
                    code: code::S_OK,
                },
                OsSignatureResult {
                    index: u32::MAX,
                    code: code::S_OK,
                },
            ],
            secondary_count: 0,
            truncated: false,
        };
        assert_eq!(cross_check(&single, &huge).comparisons.len(), 1);
    }
}
