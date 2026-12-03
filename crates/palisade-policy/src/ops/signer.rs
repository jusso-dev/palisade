//! Signer criteria (#31): signature filtering, field tests, and constraints.
//!
//! A signer criterion matches if any participating signature (accepted status, matching `source`
//! and `signature_index`) satisfies its field test and all constraints (`signed_after`,
//! `countersigned`, `min_key_bits`, `disallowed_algorithms`) under Kleene AND.

use super::{CompileErrorKind, CompiledCriterion, Note, Notes, Tri, Values};
use crate::facts::{
    DigestAlgorithm, KeyFact, SignatureSource, SignerDetails, SignerFact, SignerStatus,
};
use crate::model::{
    Criterion, Field, MAX_KEY_BITS, MAX_SIGNATURE_INDEX, Operator, SignerSource, SubjectComponent,
    TbsPosition,
};

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct SignerOpts {
    component: SubjectComponent,
    position: TbsPosition,
    accept: u8,
    allow_digest_mismatch: bool,
    source: SignerSource,
    index: Option<u8>,
    after: Option<i64>,
    countersigned: bool,
    min_key_bits: Option<u32>,
    disallowed: u8,
}

fn bit<T: PartialEq>(all: &[T], v: T) -> u8 {
    1 << all.iter().position(|x| *x == v).unwrap_or(0)
}

impl SignerOpts {
    fn accepts(&self, status: SignerStatus) -> bool {
        if status == SignerStatus::DigestMismatch {
            self.allow_digest_mismatch
        } else if self.accept == 0 {
            status.is_trusted()
        } else {
            self.accept & bit(&SignerStatus::ALL, status) != 0
        }
    }

    const fn includes(&self, source: SignatureSource) -> bool {
        matches!(
            (self.source, source),
            (SignerSource::Any, _)
                | (SignerSource::Embedded, SignatureSource::Embedded)
                | (SignerSource::Catalog, SignatureSource::Catalog)
        )
    }

    fn constraints(&self, d: &SignerDetails, notes: &mut Notes) -> Tri {
        let mut r = Tri::Match;
        if let Some(after) = self.after {
            r = r.and(known(d.timestamp.map(|t| t >= after), notes));
        }
        if self.countersigned {
            r = r.and(known(d.countersigned, notes));
        }
        if let Some(min) = self.min_key_bits {
            r = r.and(match d.keys.as_deref() {
                Some(keys) if !keys.is_empty() => keys.iter().fold(Tri::Match, |acc, &k| {
                    let t = key_test(k, min);
                    if t == Tri::Unknown {
                        notes.insert(Note::FactMalformed);
                    }
                    acc.and(t)
                }),
                Some(_) => malformed(notes),
                None => missing(notes),
            });
        }
        if self.disallowed != 0 {
            r = r.and(match d.algorithms.as_deref() {
                Some(algs) if !algs.is_empty() => Tri::from_bool(
                    algs.iter()
                        .all(|&a| self.disallowed & bit(&DigestAlgorithm::ALL, a) == 0),
                ),
                Some(_) => malformed(notes),
                None => missing(notes),
            });
        }
        r
    }
}

fn key_test(key: KeyFact, min: u32) -> Tri {
    key.rsa_equivalent_bits()
        .map_or(Tri::Unknown, |bits| Tri::from_bool(bits >= min))
}

fn missing(notes: &mut Notes) -> Tri {
    notes.insert(Note::FactMissing);
    Tri::Unknown
}

fn malformed(notes: &mut Notes) -> Tri {
    notes.insert(Note::FactMalformed);
    Tri::Unknown
}

fn known(fact: Option<bool>, notes: &mut Notes) -> Tri {
    fact.map_or_else(|| missing(notes), Tri::from_bool)
}

pub(crate) fn option_problems(c: &Criterion) -> Vec<(&'static str, CompileErrorKind)> {
    let Some(o) = c.signer.as_deref() else {
        return Vec::new();
    };
    if !c.field.is_signer() {
        return vec![(
            "signer",
            CompileErrorKind::OptionNotApplicable("signer", "`signer.*` fields"),
        )];
    }
    let invalid = |why: &str| CompileErrorKind::InvalidValue(why.to_owned());
    let mut out = Vec::new();
    if o.component.is_some() && c.field != Field::SignerPublisher {
        out.push((
            "signer/component",
            CompileErrorKind::OptionNotApplicable("signer.component", "`signer.publisher`"),
        ));
    }
    if o.position.is_some() && !c.field.has_position() {
        out.push((
            "signer/position",
            CompileErrorKind::OptionNotApplicable(
                "signer.position",
                "`signer.tbs_hash` and `signer.spki_sha256`",
            ),
        ));
    }
    match o.accept_status.as_deref() {
        Some([]) => out.push(("signer/accept_status", invalid("list at least one status"))),
        Some(list) if list.contains(&SignerStatus::DigestMismatch) => out.push((
            "signer/accept_status",
            invalid("`digest_mismatch` cannot be accepted here: the file was changed after it was signed; set `allow_digest_mismatch: true` if the rule must match it anyway"),
        )),
        _ => {}
    }
    if o.signature_index.is_some_and(|i| i > MAX_SIGNATURE_INDEX) {
        out.push((
            "signer/signature_index",
            CompileErrorKind::InvalidValue(format!("at most {MAX_SIGNATURE_INDEX}")),
        ));
    }
    if o.signed_after
        .as_deref()
        .is_some_and(|t| instant(t).is_none())
    {
        out.push((
            "signer/signed_after",
            invalid("expected an RFC 3339 time with an offset, such as `2024-01-01T00:00:00Z`"),
        ));
    }
    if o.min_key_bits.is_some_and(|b| b == 0 || b > MAX_KEY_BITS) {
        out.push((
            "signer/min_key_bits",
            CompileErrorKind::InvalidValue(format!("expected 1 to {MAX_KEY_BITS} bits")),
        ));
    }
    out
}

fn instant(s: &str) -> Option<i64> {
    let t = s.parse::<jiff::Timestamp>().ok()?;
    Some(
        t.as_second()
            .saturating_add(i64::from(t.subsec_nanosecond() > 0)),
    )
}

pub(super) fn compile_options(c: &Criterion) -> SignerOpts {
    let Some(o) = c.signer.as_deref() else {
        return SignerOpts::default();
    };
    SignerOpts {
        component: o.component.unwrap_or_default(),
        position: o.position.unwrap_or_default(),
        accept: o
            .accept_status
            .iter()
            .flatten()
            .fold(0, |acc, &s| acc | bit(&SignerStatus::ALL, s)),
        allow_digest_mismatch: o.allow_digest_mismatch,
        source: o.source.unwrap_or_default(),
        index: o.signature_index,
        after: o.signed_after.as_deref().and_then(instant),
        countersigned: o.countersigned,
        min_key_bits: o.min_key_bits,
        disallowed: o
            .disallowed_algorithms
            .iter()
            .fold(0, |acc, &a| acc | bit(&DigestAlgorithm::ALL, a)),
    }
}

pub(super) fn canonical_oid(s: &str) -> Option<String> {
    let arcs: Vec<u64> = s
        .split('.')
        .map(|a| {
            if a.is_empty() || !a.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                a.parse().ok()
            }
        })
        .collect::<Option<_>>()?;
    (arcs.len() >= 2 && arcs[0] <= 2).then(|| {
        arcs.iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(".")
    })
}

fn is_digest(fact: &str) -> bool {
    matches!(fact.len(), 40 | 64 | 96 | 128) && fact.bytes().all(|b| b.is_ascii_hexdigit())
}

fn eval_mid(mid: Option<&[String]>, one: &mut impl FnMut(Option<&str>) -> Tri) -> Tri {
    match mid {
        Some(list) => list
            .iter()
            .fold(Tri::NoMatch, |acc, h| acc.or(one(Some(h)))),
        None => one(None),
    }
}

fn eval_pos(
    pos: TbsPosition,
    leaf: Option<&str>,
    mid: Option<&[String]>,
    root: Option<&str>,
    one: &mut impl FnMut(Option<&str>) -> Tri,
) -> Tri {
    match pos {
        TbsPosition::Leaf => one(leaf),
        TbsPosition::Root => one(root),
        TbsPosition::Intermediate => eval_mid(mid, one),
        TbsPosition::Any => one(leaf).or(eval_mid(mid, one)).or(one(root)),
    }
}

impl CompiledCriterion {
    pub(super) fn eval_signers(&self, signers: Option<&[SignerFact]>, notes: &mut Notes) -> Tri {
        let Some(signers) = signers else {
            return missing(notes);
        };
        let o = &self.signer;
        let (mut result, mut untrusted) = (Tri::NoMatch, false);
        for (index, signer) in signers.iter().filter(|s| o.includes(s.source)).enumerate() {
            if o.index.is_some_and(|i| usize::from(i) != index) {
                continue;
            }
            if !o.accepts(signer.status) {
                untrusted = true;
                continue;
            }
            let test = self.signer_test(signer, notes);
            if test == Tri::NoMatch {
                continue;
            }
            result = result.or(test.and(o.constraints(&signer.details, notes)));
            if result == Tri::Match {
                break;
            }
        }
        if result == Tri::NoMatch && untrusted {
            notes.insert(Note::SignerNotTrusted);
        }
        result
    }

    fn signer_test(&self, s: &SignerFact, notes: &mut Notes) -> Tri {
        let d = &s.details;
        let fact = match self.field {
            Field::SignerPublisher => match self.signer.component {
                SubjectComponent::Cn => s.publisher.as_deref(),
                SubjectComponent::O => d.subject_organization.as_deref(),
                SubjectComponent::FullDn => d.subject_dn.as_deref(),
            },
            Field::SignerIssuer => s.issuer.as_deref(),
            Field::SignerLeafThumbprint => s.leaf_thumbprint_sha256.as_deref(),
            Field::SignerLeafThumbprintSha1 => d.leaf_thumbprint_sha1.as_deref(),
            Field::SignerPca => d.pca.as_deref(),
            Field::SignerRootThumbprint => d.root_thumbprint_sha256.as_deref(),
            Field::SignerRootThumbprintSha1 => d.root_thumbprint_sha1.as_deref(),
            Field::SignerTbsHash => return self.tbs_test(d, notes),
            Field::SignerSpkiSha256 => return self.spki_test(d, notes),
            Field::SignerEku => return self.eku_test(d, notes),
            _ => return malformed(notes),
        };
        match fact {
            Some(f) => self.eval_value(f, notes),
            None => missing(notes),
        }
    }

    fn tbs_test(&self, d: &SignerDetails, notes: &mut Notes) -> Tri {
        let Values::Text(want) = &self.values else {
            return malformed(notes);
        };
        let mut one = |fact: Option<&str>| match fact {
            Some(f) if is_digest(f) => {
                Tri::from_bool(want.iter().any(|w| f.eq_ignore_ascii_case(w)))
            }
            Some(_) => malformed(notes),
            None => missing(notes),
        };
        eval_pos(
            self.signer.position,
            d.leaf_tbs_hash.as_deref(),
            d.intermediate_tbs_hashes.as_deref(),
            d.root_tbs_hash.as_deref(),
            &mut one,
        )
    }

    fn spki_test(&self, d: &SignerDetails, notes: &mut Notes) -> Tri {
        let mut one = |fact: Option<&str>| match fact {
            Some(f) => self.eval_value(f, notes),
            None => missing(notes),
        };
        eval_pos(
            self.signer.position,
            d.leaf_spki_sha256.as_deref(),
            d.intermediate_spki_sha256.as_deref(),
            d.root_spki_sha256.as_deref(),
            &mut one,
        )
    }

    fn eku_test(&self, d: &SignerDetails, notes: &mut Notes) -> Tri {
        let Values::Tags(want) = &self.values else {
            return malformed(notes);
        };
        let Some(ekus) = d.eku.as_deref() else {
            return missing(notes);
        };
        let mut unreadable = false;
        let have: Vec<String> = ekus
            .iter()
            .filter_map(|e| {
                let c = canonical_oid(e);
                unreadable |= c.is_none();
                c
            })
            .collect();
        if unreadable {
            notes.insert(Note::FactMalformed);
        }
        let held = |w: &String| {
            if have.contains(w) {
                Tri::Match
            } else if unreadable {
                Tri::Unknown
            } else {
                Tri::NoMatch
            }
        };
        if self.operator == Operator::AllOf {
            want.iter().map(held).fold(Tri::Match, Tri::and)
        } else {
            want.iter().map(held).fold(Tri::NoMatch, Tri::or)
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Selector {
    component: SubjectComponent,
    position: TbsPosition,
}

impl Selector {
    pub(crate) fn of(c: &Criterion) -> Self {
        let o = c.signer.as_deref();
        Self {
            component: o
                .and_then(|o| o.component)
                .filter(|_| c.field == Field::SignerPublisher)
                .unwrap_or_default(),
            position: o
                .and_then(|o| o.position)
                .filter(|_| c.field.has_position())
                .unwrap_or_default(),
        }
    }
}

fn observed_pos(
    pos: TbsPosition,
    leaf: &Option<String>,
    mid: &Option<Vec<String>>,
    root: &Option<String>,
) -> Option<String> {
    let join = |parts: Vec<&str>| (!parts.is_empty()).then(|| parts.join(", "));
    let mid_it = mid.iter().flatten().map(String::as_str);
    match pos {
        TbsPosition::Leaf => leaf.clone(),
        TbsPosition::Root => root.clone(),
        TbsPosition::Intermediate => join(mid_it.collect()),
        TbsPosition::Any => join(
            leaf.as_deref()
                .into_iter()
                .chain(mid_it)
                .chain(root.as_deref())
                .collect(),
        ),
    }
}

pub(crate) fn observed(field: Field, sel: Selector, s: &SignerFact) -> Option<String> {
    let d = &s.details;
    match field {
        Field::SignerPublisher => match sel.component {
            SubjectComponent::Cn => s.publisher.clone(),
            SubjectComponent::O => d.subject_organization.clone(),
            SubjectComponent::FullDn => d.subject_dn.clone(),
        },
        Field::SignerIssuer => s.issuer.clone(),
        Field::SignerLeafThumbprint => s.leaf_thumbprint_sha256.clone(),
        Field::SignerLeafThumbprintSha1 => d.leaf_thumbprint_sha1.clone(),
        Field::SignerPca => d.pca.clone(),
        Field::SignerRootThumbprint => d.root_thumbprint_sha256.clone(),
        Field::SignerRootThumbprintSha1 => d.root_thumbprint_sha1.clone(),
        Field::SignerTbsHash => observed_pos(
            sel.position,
            &d.leaf_tbs_hash,
            &d.intermediate_tbs_hashes,
            &d.root_tbs_hash,
        ),
        Field::SignerSpkiSha256 => observed_pos(
            sel.position,
            &d.leaf_spki_sha256,
            &d.intermediate_spki_sha256,
            &d.root_spki_sha256,
        ),
        Field::SignerEku => d.eku.as_ref().map(|e| e.join(", ")),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
