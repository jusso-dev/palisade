//! Instantiate a selected catalogue rule only from the observed, verified identities.
use super::{
    Config, DAY_MICROS, Date, Evidence, Field, Identity, Match, Part, Recommendation, Timestamp,
    Uuid7, explain,
};
use crate::catalogue::{Category, Entry, RuleTemplate};
use palisade_policy::model::{Criterion, Operator, SignerOptions, TbsPosition};
use std::collections::BTreeSet;

pub(crate) fn select_template(
    rec: &mut Recommendation,
    entry: &Entry,
    template: RuleTemplate,
    evidence: &Evidence,
    config: &Config,
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<(), String> {
    if entry.category == Category::KnownMalicious || !entry.recommended_rules.contains(&template) {
        return Err("this entry does not offer the selected allow template".into());
    }
    let identity = match template {
        RuleTemplate::PublisherProductVersion => Identity::PublisherProductVersion,
        RuleTemplate::PublisherProduct => Identity::PublisherProduct,
        RuleTemplate::PackageFamily => Identity::PackageFamily,
        RuleTemplate::DenyHash => return Err("deny templates must use the deny action".into()),
    };
    if !config.allowed.contains(&identity) {
        return Err("the selected template is disabled for recommendations".into());
    }
    let part = Part {
        evidence,
        subject: &rec.subject,
        files: &rec.evidence.files,
        config,
        review_by: Date(
            now.unix_micros().div_euclid(DAY_MICROS) + config.review_days.clamp(1, 3650),
        ),
    };
    let mut scopes = BTreeSet::new();
    let i = &entry.identification;
    for hash in part.files {
        let f = evidence.files.get(hash).ok_or("missing file evidence")?;
        let publisher = f.publisher.as_deref().ok_or("missing trusted publisher")?;
        match template {
            RuleTemplate::DenyHash => return Err("deny templates must use the deny action".into()),
            RuleTemplate::PackageFamily => {
                let package = i
                    .packages
                    .iter()
                    .find(|p| {
                        f.package_verified
                            && f.kind == Some(crate::apps::FileKind::Package)
                            && f.pfn
                                .as_ref()
                                .is_some_and(|n| n.eq_ignore_ascii_case(&p.pfn))
                            && publisher.eq_ignore_ascii_case(&p.publisher)
                    })
                    .ok_or("no verified catalogue package family for an observed file")?;
                scopes.insert((publisher, package.pfn.as_str(), None));
            }
            RuleTemplate::PublisherProduct | RuleTemplate::PublisherProductVersion => {
                if f.kind == Some(crate::apps::FileKind::Driver) {
                    return Err("this template is unavailable for drivers".into());
                }
                let product = f
                    .product_name
                    .as_ref()
                    .filter(|p| i.products.contains(p))
                    .ok_or("the observed product name is outside this entry")?;
                let signer = i
                    .signers
                    .iter()
                    .find(|s| {
                        publisher.eq_ignore_ascii_case(&s.publisher)
                            && s.tbs_hash.as_ref().is_none_or(|h| {
                                f.signer_tbs
                                    .as_ref()
                                    .is_some_and(|actual| actual.eq_ignore_ascii_case(h))
                            })
                    })
                    .ok_or("the observed signer is outside this entry")?;
                scopes.insert((publisher, product.as_str(), signer.tbs_hash.as_deref()));
            }
        }
    }
    if scopes.is_empty() {
        return Err("no qualifying files for this template".into());
    }
    let mut trees = Vec::new();
    for (publisher, name, pin) in scopes {
        let field = if template == RuleTemplate::PackageFamily {
            Field::PackageFamilyName
        } else {
            Field::MetaProductName
        };
        let mut scope = Criterion::new(field, Operator::Equals, [name]);
        if field == Field::MetaProductName {
            scope.case_sensitive = Some(true);
        }
        let mut all = vec![
            Match::Criterion(Criterion::new(
                Field::SignerPublisher,
                Operator::Equals,
                [publisher],
            )),
            Match::Criterion(scope),
        ];
        if let Some(hash) = pin {
            let mut leaf = Criterion::new(Field::SignerTbsHash, Operator::Equals, [hash]);
            leaf.signer = Some(Box::new(SignerOptions {
                position: Some(TbsPosition::Leaf),
                ..Default::default()
            }));
            all.push(Match::Criterion(leaf));
        }
        if template == RuleTemplate::PublisherProductVersion {
            let min = i
                .min_supported_version
                .as_deref()
                .ok_or("missing catalogue minimum version")?;
            all.push(Match::Criterion(Criterion::new(
                Field::MetaFileVersion,
                Operator::VersionGe,
                [min],
            )));
        }
        trees.push(Match::All(all));
    }
    rec.chosen = part.checked_option(identity, trees, new_id)?;
    rec.explanation = explain(&rec.subject, &rec.chosen, &rec.evidence);
    rec.key = format!("{}:catalogue:{}:{identity:?}", rec.key, entry.id);
    rec.alternatives.clear();
    Ok(())
}
