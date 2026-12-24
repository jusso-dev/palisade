//! Whether one compiled policy only lets more run than another.
//!
//! The files a rule means change without the policy changing, and then the
//! native policy gains a hash or a certificate. That cannot stop a machine
//! that works, so it needs no trial. The same bundle can also become stricter,
//! for example when the device loses its server and `mode_disconnected`
//! applies, and that does need one.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use palisade_core::codeintegrity::VersionEx;
use palisade_policy::native::ci::ir::{
    CiPolicy, FileRule, FileRuleKind, Origin, Signer, SignerSet,
};

use crate::native::compile::OWN_HASH_PREFIX;

/// Whether everything `old` lets run also runs under `new`: `new` keeps every
/// allow, adds no deny, and changes no setting. When in doubt, no. An allow of
/// one of the hashes in `as_images` lets nothing run
/// ([`crate::native::compile::NativePolicy::as_images`]).
#[must_use]
pub fn only_relaxes(old: &[CiPolicy], new: &[CiPolicy], as_images: &BTreeSet<String>) -> bool {
    old.len() == new.len()
        && new.iter().all(|new| {
            old.iter()
                .find(|old| old.policy_id == new.policy_id)
                .is_some_and(|old| {
                    let (was, is) = (Effects::of(old, as_images), Effects::of(new, as_images));
                    frame(old) == frame(new)
                        && was.allows.is_subset(&is.allows)
                        && is.denies.is_subset(&was.denies)
                })
        })
}

/// The policy without its rules and its number.
fn frame(policy: &CiPolicy) -> CiPolicy {
    let mut frame = policy.clone();
    frame.version = VersionEx::ZERO;
    frame.file_rules.clear();
    frame.signers.clear();
    frame.ekus.clear();
    frame.ci_signers.clear();
    for scenario in &mut frame.scenarios {
        scenario.product_signers = SignerSet::default();
        scenario.test_signers = SignerSet::default();
        scenario.test_signing_signers = SignerSet::default();
    }
    frame
}

/// What the rules of a policy say, without the IDs they have in it.
#[derive(Default)]
struct Effects {
    allows: BTreeSet<String>,
    denies: BTreeSet<String>,
}

impl Effects {
    fn of(policy: &CiPolicy, as_images: &BTreeSet<String>) -> Self {
        let mut out = Self::default();
        for scenario in &policy.scenarios {
            let sets = [
                &scenario.product_signers,
                &scenario.test_signers,
                &scenario.test_signing_signers,
            ];
            for (n, set) in sets.into_iter().enumerate() {
                let place = format!("{} {n}", scenario.value);
                for id in &set.file_rules_ref {
                    // Palisade's own programs change with every upgrade, and
                    // their folder is allowed besides.
                    if id.starts_with(OWN_HASH_PREFIX) {
                        continue;
                    }
                    let rule = policy.file_rules.iter().find(|r| &r.id == id);
                    let text = format!("{place} file {}", file(policy, id));
                    if rule.is_some_and(|r| r.kind == FileRuleKind::Deny) {
                        out.denies.insert(text);
                    } else if !rule
                        .and_then(|r| r.hash.as_ref())
                        .is_some_and(|h| as_images.contains(h))
                    {
                        out.allows.insert(text);
                    }
                }
                for s in &set.allowed_signers {
                    for text in signer(policy, &s.signer_id, &s.except_deny_rules) {
                        out.allows.insert(format!("{place} signer {text}"));
                    }
                }
                for s in &set.denied_signers {
                    for text in signer(policy, &s.signer_id, &s.except_allow_rules) {
                        out.denies.insert(format!("{place} signer {text}"));
                    }
                }
            }
        }
        for id in &policy.ci_signers {
            for text in signer(policy, id, &[]) {
                out.allows.insert(format!("code {text}"));
            }
        }
        out
    }
}

fn file(policy: &CiPolicy, id: &str) -> String {
    let Some(rule) = policy.file_rules.iter().find(|r| r.id == id) else {
        return format!("unknown {id}");
    };
    let bare = FileRule {
        id: String::new(),
        friendly_name: None,
        comment: None,
        origin: Origin::Palisade,
        backref: None,
        ..rule.clone()
    };
    format!("{bare:?}")
}

/// The signer once for each file it is limited to, since every one is an
/// allow or a deny of its own.
fn signer(policy: &CiPolicy, id: &str, except: &[String]) -> Vec<String> {
    let Some(signer) = policy.signers.iter().find(|s| s.id == id) else {
        return vec![format!("unknown {id}")];
    };
    let mut uses: Vec<&str> = signer
        .cert_ekus
        .iter()
        .map(|id| {
            let eku = policy.ekus.iter().find(|e| &e.id == id);
            eku.map_or(id.as_str(), |e| e.value_hex.as_str())
        })
        .collect();
    uses.sort_unstable();
    let mut except: Vec<_> = except.iter().map(|id| file(policy, id)).collect();
    except.sort_unstable();
    let bare = Signer {
        id: String::new(),
        name: String::new(),
        cert_ekus: Vec::new(),
        file_attrib_refs: Vec::new(),
        comment: None,
        origin: Origin::Palisade,
        backref: None,
        ..signer.clone()
    };
    let whole = format!("{bare:?} for {uses:?} except {except:?}");
    if signer.file_attrib_refs.is_empty() {
        return vec![whole];
    }
    signer
        .file_attrib_refs
        .iter()
        .map(|id| format!("{whole} only {}", file(policy, id)))
        .collect()
}

#[cfg(test)]
mod tests {
    use palisade_core::codeintegrity::RuleOption;
    use palisade_policy::native::ci::baseline::apply_os_baseline;
    use palisade_policy::native::ci::ir::{
        AllowedSigner, CertRoot, DeniedSigner, deterministic_guid,
    };

    use super::*;

    fn with(rules: &[(&str, FileRuleKind, &str)]) -> CiPolicy {
        let mut p = CiPolicy::new_base(deterministic_guid("relax"), "Relax");
        p.options.insert(RuleOption::EnabledUmci);
        apply_os_baseline(&mut p);
        for (id, kind, hash) in rules {
            let mut rule = FileRule::new(*id, *kind);
            rule.hash = Some(hash.repeat(32));
            p.scenarios[1]
                .product_signers
                .file_rules_ref
                .push(rule.id.clone());
            p.file_rules.push(rule);
        }
        p
    }

    /// Adds a signer limited to the files with these names.
    fn signed(mut p: CiPolicy, id: &str, deny: bool, files: &[&str]) -> CiPolicy {
        let attribs: Vec<_> = files.iter().map(|f| format!("ID_FILEATTRIB_{f}")).collect();
        for (id, name) in attribs.iter().zip(files) {
            let mut rule = FileRule::new(id.clone(), FileRuleKind::FileAttrib);
            rule.file_name = Some((*name).to_owned());
            p.file_rules.push(rule);
        }
        p.signers.push(Signer {
            id: id.to_owned(),
            name: id.to_owned(),
            sign_time_after: None,
            cert_root: CertRoot::Tbs("AB".repeat(32)),
            cert_ekus: Vec::new(),
            cert_issuer: None,
            cert_publisher: Some("Example Ltd".to_owned()),
            cert_oem_id: None,
            file_attrib_refs: attribs,
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        let user = &mut p.scenarios[1].product_signers;
        if deny {
            user.denied_signers.push(DeniedSigner {
                signer_id: id.to_owned(),
                except_allow_rules: Vec::new(),
            });
        } else {
            user.allowed_signers.push(AllowedSigner {
                signer_id: id.to_owned(),
                except_deny_rules: Vec::new(),
            });
        }
        p
    }

    #[test]
    fn only_more_allows_or_fewer_denies_relax() {
        use FileRuleKind::{Allow, Deny};
        let relaxes = |old: &CiPolicy, new: &CiPolicy| {
            only_relaxes(
                std::slice::from_ref(old),
                std::slice::from_ref(new),
                &BTreeSet::new(),
            )
        };
        let one = with(&[("A1", Allow, "AA"), ("D1", Deny, "DD")]);
        // The IDs and the number are the deployment's, not the rules'.
        let mut two = with(&[("A7", Allow, "BB"), ("A8", Allow, "AA"), ("D9", Deny, "DD")]);
        two.version = VersionEx::new(10, 1, 0, 9);
        assert!(relaxes(&one, &one) && relaxes(&one, &two));
        assert!(!relaxes(&two, &one), "an allow is gone");
        assert!(relaxes(&one, &with(&[("A1", Allow, "AA")])));
        assert!(!relaxes(&with(&[("A1", Allow, "AA")]), &one), "a new deny");

        let plain = with(&[]);
        let mut stricter = plain.clone();
        stricter
            .options
            .insert(RuleOption::RequiredEnforceStoreApplications);
        assert!(!relaxes(&plain, &stricter), "another setting");
        // The allowance for unknown drivers goes.
        let mut drivers = plain.clone();
        let mut any = FileRule::new("ID_ALLOW_UNKNOWN_DRIVERS", Allow);
        any.file_name = Some("*".to_owned());
        drivers.scenarios[0]
            .product_signers
            .file_rules_ref
            .push(any.id.clone());
        drivers.file_rules.push(any);
        assert!(!relaxes(&drivers, &plain) && relaxes(&plain, &drivers));
        // A program of Palisade's was upgraded.
        let own = |hash| with(&[(concat!("ID_ALLOW_PALISADE_HASH_", "1"), Allow, hash)]);
        assert!(relaxes(&own("AA"), &own("BB")));
        assert!(!only_relaxes(&[], &[plain], &BTreeSet::new()));
    }

    #[test]
    fn a_signer_counts_for_each_file_it_is_limited_to() {
        let relaxes = |old: &CiPolicy, new: &CiPolicy| {
            only_relaxes(
                std::slice::from_ref(old),
                std::slice::from_ref(new),
                &BTreeSet::new(),
            )
        };
        let plain = with(&[]);
        let allow = |files: &[&str]| signed(plain.clone(), "S1", false, files);
        let deny = |files: &[&str]| signed(plain.clone(), "S1", true, files);
        assert!(relaxes(&allow(&["a.exe"]), &allow(&["b.exe", "a.exe"])));
        assert!(!relaxes(&allow(&["a.exe", "b.exe"]), &allow(&["a.exe"])));
        assert!(!relaxes(&deny(&["a.exe"]), &deny(&["a.exe", "b.exe"])));
        assert!(relaxes(&deny(&["a.exe", "b.exe"]), &deny(&["a.exe"])));
        assert!(relaxes(&plain, &allow(&[])) && !relaxes(&plain, &deny(&[])));
    }
}
