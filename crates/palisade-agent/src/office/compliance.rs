//! Essential Eight "Restrict office suite macros" assessment (#101).
//!
//! Each macro-related ISM control gets one of the four E17 labels per user,
//! and the device takes the worst label across its users. The inputs are the
//! effective settings ([`super::inventory`]), the Trusted Location write
//! check ([`super::acl`]), the trusted publisher store, and Palisade's own
//! `office_macro` controls (which count as an alternate control where they
//! compensate for a missing office suite setting).

#![forbid(unsafe_code)]

use palisade_fileid::authenticode::CertSummary;
use palisade_policy::model::Date;
use palisade_policy::scripts::office_macro::{
    OfficeApp, OfficeMacroSettings, publisher_review_due,
};
use palisade_policy::scripts::{EffectiveScriptMode, ScriptSettings};
use serde::{Deserialize, Serialize};

use super::acl::TrustedLocationFinding;
use super::inventory::{
    EffectiveAppSettings, EffectiveDword, EffectiveMacroSettings, TrustedLocation,
};
use super::runtime::OfficeMacroGuard;

/// Every macro-related ISM control assessed, in report order.
pub const MACRO_ISM_CONTROLS: [&str; 12] = [
    "ISM-1671", "ISM-1488", "ISM-1672", "ISM-1489", "ISM-1673", "ISM-1674", "ISM-1890", "ISM-1487",
    "ISM-1675", "ISM-1891", "ISM-1676", "ISM-1542",
];

/// E17 assessment label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum E8Outcome {
    /// The control is implemented.
    Effective,
    /// A different control meets the intent.
    AlternateControl,
    /// The state cannot be determined.
    NoVisibility,
    /// The control is not implemented.
    Ineffective,
}

impl E8Outcome {
    /// The worse of two labels (`Ineffective` > `NoVisibility` > `AlternateControl` > `Effective`).
    #[must_use]
    pub fn worst(self, other: Self) -> Self {
        self.max(other)
    }
}

/// One control's assessment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsmAssessment {
    /// ISM control ID (`ISM-1671`).
    pub ism: String,
    /// The label.
    pub outcome: E8Outcome,
    /// Why.
    pub detail: String,
}

/// A certificate in the trusted publisher store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherStoreEntry {
    /// SHA-256 thumbprint (lowercase hex).
    pub sha256_thumbprint: String,
    /// Subject common name, or the full subject.
    pub subject: String,
    /// `notAfter` in Unix seconds.
    pub not_after: i64,
}

impl PublisherStoreEntry {
    /// Summarises a parsed store certificate.
    #[must_use]
    pub fn from_cert(cert: &CertSummary) -> Self {
        Self {
            sha256_thumbprint: cert.sha256_thumbprint.to_ascii_lowercase(),
            subject: cert
                .subject
                .common_name()
                .map_or_else(|| cert.subject.to_string(), str::to_owned),
            not_after: cert.not_after,
        }
    }
}

/// Palisade's own macro controls in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PalisadeMacroControls {
    /// The `office_macro` mode.
    pub mode: EffectiveScriptMode,
    /// Whether internet-origin macros need a trusted publisher.
    pub block_from_internet_origin: bool,
    /// Whether a Win32 `Declare` block rule is in force.
    pub blocks_win32_declare: bool,
    /// The runtime settings (for the publisher review).
    pub settings: OfficeMacroSettings,
}

impl PalisadeMacroControls {
    /// Reads the controls from script settings.
    #[must_use]
    pub fn from_settings(settings: &ScriptSettings) -> Self {
        let guard = OfficeMacroGuard::from_settings(settings);
        Self {
            mode: guard.mode(),
            block_from_internet_origin: settings.office_macro.block_from_internet_origin,
            blocks_win32_declare: guard.has_block_rule("macro.vba.win32_declare"),
            settings: settings.office_macro.clone(),
        }
    }

    const fn enforcing(&self) -> bool {
        matches!(self.mode, EffectiveScriptMode::Enforce)
    }

    const fn inspecting(&self) -> bool {
        !matches!(self.mode, EffectiveScriptMode::Disabled)
    }
}

/// Everything one user's assessment needs.
#[derive(Clone, Debug)]
pub struct MacroComplianceInput<'a> {
    /// The user's effective settings, or `None` when unreadable.
    pub settings: Option<&'a EffectiveMacroSettings>,
    /// Office suite applications installed on the device.
    pub installed_apps: &'a [OfficeApp],
    /// Trusted Location findings for the user's locations, or `None` if not checked.
    pub location_findings: Option<&'a [TrustedLocationFinding]>,
    /// The trusted publisher store, or `None` if unreadable.
    pub publisher_store: Option<&'a [PublisherStoreEntry]>,
    /// Whether the OS attack-surface rule that blocks Win32 API calls from
    /// macros is enforced (`None` when unknown).
    pub os_macro_win32_rule_enforced: Option<bool>,
    /// Palisade's controls.
    pub palisade: &'a PalisadeMacroControls,
    /// Assessment date.
    pub as_of: Date,
}

/// The device-level macro compliance view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceMacroCompliance {
    /// Worst label per control across users.
    pub controls: Vec<IsmAssessment>,
    /// Users assessed.
    pub users: usize,
}

impl DeviceMacroCompliance {
    /// The label of `ism`.
    #[must_use]
    pub fn outcome(&self, ism: &str) -> Option<E8Outcome> {
        self.controls
            .iter()
            .find(|c| c.ism == ism)
            .map(|c| c.outcome)
    }
}

/// Apps that run VBA and have the macro notification setting.
fn macro_apps(installed: &[OfficeApp]) -> Vec<OfficeApp> {
    installed
        .iter()
        .copied()
        .filter(|a| *a != OfficeApp::MailClient)
        .collect()
}

fn a(ism: &str, outcome: E8Outcome, detail: impl Into<String>) -> IsmAssessment {
    IsmAssessment {
        ism: ism.to_owned(),
        outcome,
        detail: detail.into(),
    }
}

/// Assesses one user.
#[must_use]
pub fn assess_user(input: &MacroComplianceInput<'_>) -> Vec<IsmAssessment> {
    use E8Outcome::{AlternateControl, Effective, Ineffective, NoVisibility};
    let p = input.palisade;
    let apps = macro_apps(input.installed_apps);
    let mut out = Vec::with_capacity(MACRO_ISM_CONTROLS.len());

    let Some(eff) = input.settings else {
        for ism in MACRO_ISM_CONTROLS {
            out.push(a(
                ism,
                NoVisibility,
                "the user's macro settings could not be read",
            ));
        }
        return out;
    };
    if apps.is_empty() {
        for ism in MACRO_ISM_CONTROLS {
            out.push(a(
                ism,
                Effective,
                "no office suite applications are installed",
            ));
        }
        return out;
    }
    let per_app: Vec<&EffectiveAppSettings> = apps.iter().filter_map(|x| eff.app(*x)).collect();
    let all = |f: &dyn Fn(&EffectiveAppSettings) -> bool| per_app.iter().all(|s| f(s));
    let vba_off = eff.vba_off.is_policy_value(1);
    // `VBAWarnings=4` ("disable without notification") disables macros
    // everywhere except Trusted Locations, which still run them.
    let disable_all = |s: &EffectiveAppSettings| vba_off || s.vba_warnings.is_policy_value(4);
    let locations_off =
        |s: &EffectiveAppSettings| vba_off || s.all_locations_disabled.is_policy_value(1);
    // No macro can run at all: VBA is off, or macros are disabled and so are
    // the Trusted Locations that would otherwise still run them.
    let no_macros = |s: &EffectiveAppSettings| vba_off || (disable_all(s) && locations_off(s));
    let signed_only =
        |s: &EffectiveAppSettings| disable_all(s) || s.vba_warnings.is_policy_value(3);
    // A control whose inputs could not be read is unverified, not failed.
    let unread = |suite: &[&EffectiveDword],
                  fields: &dyn Fn(&EffectiveAppSettings) -> Vec<EffectiveDword>|
     -> bool {
        suite.iter().any(|d| d.is_unreadable())
            || per_app
                .iter()
                .any(|s| fields(s).iter().any(EffectiveDword::is_unreadable))
    };
    let fail = |ism: &str, unknown: bool, detail: String| {
        if unknown {
            a(
                ism,
                NoVisibility,
                format!("some settings could not be read ({detail})"),
            )
        } else {
            a(ism, Ineffective, detail)
        }
    };
    let warnings = |s: &EffectiveAppSettings| vec![s.vba_warnings];
    let failing = |pred: &dyn Fn(&EffectiveAppSettings) -> bool| -> String {
        per_app
            .iter()
            .filter(|s| !pred(s))
            .map(|s| s.app.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };

    // ISM-1671: macros disabled for users without a demonstrated requirement.
    out.push(if all(&signed_only) {
        a(
            "ISM-1671",
            Effective,
            "macros are disabled (or limited to signed macros) by policy",
        )
    } else if p.enforcing() {
        a(
            "ISM-1671",
            AlternateControl,
            "Palisade office_macro enforcement controls macro execution",
        )
    } else {
        fail(
            "ISM-1671",
            unread(&[&eff.vba_off], &warnings),
            format!(
                "macros are not disabled by policy for: {}",
                failing(&signed_only)
            ),
        )
    });

    // ISM-1488: macros in files from the internet are blocked.
    // Every macro app has the setting, so only actual blocking evidence counts.
    let blocks_internet =
        |s: &EffectiveAppSettings| disable_all(s) || s.block_internet.is_policy_value(1);
    out.push(if all(&blocks_internet) {
        a(
            "ISM-1488",
            Effective,
            "internet-origin macros are blocked by policy",
        )
    } else if p.enforcing() && p.block_from_internet_origin {
        a(
            "ISM-1488",
            AlternateControl,
            "Palisade blocks internet-origin macros unless signed by a trusted publisher",
        )
    } else {
        fail(
            "ISM-1488",
            unread(&[&eff.vba_off], &|s| vec![s.vba_warnings, s.block_internet]),
            format!(
                "internet-origin macros are not blocked for: {}",
                failing(&blocks_internet)
            ),
        )
    });

    // ISM-1672: macro antivirus scanning is enabled.
    out.push(if vba_off || eff.macro_runtime_scan_scope.is_policy_value(2) {
        a("ISM-1672", Effective, "macro runtime scanning covers all documents")
    } else if p.inspecting() {
        a("ISM-1672", AlternateControl, "Palisade inspects macro content through AMSI; runtime scan scope is not set to all documents")
    } else {
        fail(
            "ISM-1672",
            unread(&[&eff.vba_off, &eff.macro_runtime_scan_scope], &|_| Vec::new()),
            "macro runtime scanning is not enabled for all documents".to_owned(),
        )
    });

    // ISM-1489: users cannot change macro security settings.
    let locked = |s: &EffectiveAppSettings| vba_off || s.vba_warnings.source.is_policy();
    out.push(if all(&locked) {
        a(
            "ISM-1489",
            Effective,
            "macro settings are set in the policy hive, which users cannot change",
        )
    } else {
        fail(
            "ISM-1489",
            unread(&[&eff.vba_off], &warnings),
            format!(
                "macro settings are user-changeable for: {}",
                failing(&locked)
            ),
        )
    });

    // ISM-1673: macros cannot make Win32 API calls.
    out.push(
        if all(&no_macros) || input.os_macro_win32_rule_enforced == Some(true) {
            a(
                "ISM-1673",
                Effective,
                "Win32 API calls from macros are blocked",
            )
        } else if p.enforcing() && p.blocks_win32_declare {
            a(
                "ISM-1673",
                AlternateControl,
                "Palisade blocks Win32 `Declare` usage in macros",
            )
        } else if input.os_macro_win32_rule_enforced.is_none() {
            a(
                "ISM-1673",
                NoVisibility,
                "the OS rule blocking Win32 API calls from macros could not be checked",
            )
        } else {
            fail(
                "ISM-1673",
                unread(&[&eff.vba_off], &|s| {
                    vec![s.vba_warnings, s.all_locations_disabled]
                }),
                "Win32 API calls from macros are not blocked".to_owned(),
            )
        },
    );

    // ISM-1674: only sandboxed, Trusted Location or trusted-publisher macros run.
    out.push(if all(&signed_only) {
        a(
            "ISM-1674",
            Effective,
            "only macros signed by a trusted publisher (or in Trusted Locations) can run",
        )
    } else {
        fail(
            "ISM-1674",
            unread(&[&eff.vba_off], &warnings),
            format!(
                "unsigned macros can be enabled for: {}",
                failing(&signed_only)
            ),
        )
    });

    // ISM-1890: macros are checked before signing or placing in Trusted Locations.
    out.push(a(
        "ISM-1890",
        NoVisibility,
        "a procedural control; record the macro review process as evidence",
    ));

    // ISM-1487: only privileged users can write to Trusted Locations.
    out.push(if all(&locations_off) {
        a("ISM-1487", Effective, "Trusted Locations are disabled")
    } else if let Some(findings) = input.location_findings {
        let in_force: Vec<&EffectiveAppSettings> = per_app
            .iter()
            .copied()
            .filter(|s| !locations_off(s))
            .collect();
        assess_location_findings(&in_force, findings)
    } else {
        a(
            "ISM-1487",
            NoVisibility,
            "Trusted Location permissions were not checked",
        )
    });

    // ISM-1675: untrusted-publisher macros cannot be enabled via the message bar.
    // Apps without the message-bar setting offer no prompt once limited to signed macros.
    let no_prompt = |s: &EffectiveAppSettings| {
        disable_all(s)
            || (s.vba_warnings.is_policy_value(3)
                && (s.no_trust_bar_unsigned.is_policy_value(1)
                    || !s.app.supports(
                        palisade_policy::scripts::office_macro::AppSetting::NoTrustBarForUnsigned,
                    )))
    };
    out.push(if all(&no_prompt) {
        a(
            "ISM-1675",
            Effective,
            "users cannot enable untrusted-publisher macros from the message bar",
        )
    } else {
        fail(
            "ISM-1675",
            unread(&[&eff.vba_off], &|s| {
                vec![s.vba_warnings, s.no_trust_bar_unsigned]
            }),
            format!(
                "the message bar can enable untrusted macros for: {}",
                failing(&no_prompt)
            ),
        )
    });

    // ISM-1891: non-V3 signed macros cannot be enabled.
    out.push(
        if all(&no_macros) || eff.only_v3_signatures.is_policy_value(1) {
            a("ISM-1891", Effective, "only V3 VBA signatures are trusted")
        } else {
            fail(
                "ISM-1891",
                unread(&[&eff.vba_off, &eff.only_v3_signatures], &|s| {
                    vec![s.vba_warnings, s.all_locations_disabled]
                }),
                "legacy VBA signatures are still trusted".to_owned(),
            )
        },
    );

    // ISM-1676: the trusted publisher list is validated at least annually.
    out.push(assess_publishers(input));

    // ISM-1542: OLE packages cannot be activated.
    let ole = |s: &EffectiveAppSettings| {
        !s.app
            .supports(palisade_policy::scripts::office_macro::AppSetting::PackagerPrompt)
            || s.packager_prompt.is_policy_value(2)
    };
    out.push(if all(&ole) {
        a(
            "ISM-1542",
            Effective,
            "OLE package activation is disallowed by policy",
        )
    } else {
        fail(
            "ISM-1542",
            unread(&[], &|s| vec![s.packager_prompt]),
            format!("OLE packages can be activated in: {}", failing(&ole)),
        )
    });
    out
}

/// ISM-1487 for the apps whose Trusted Locations are in force. Each
/// expected location needs exactly one finding with the same identity (app,
/// scope, key, path and subfolder setting). A missing, duplicate or
/// unexpected finding, or an inventory that could not list every location,
/// leaves the control unverified.
fn assess_location_findings(
    in_force: &[&EffectiveAppSettings],
    findings: &[TrustedLocationFinding],
) -> IsmAssessment {
    use E8Outcome::{Effective, Ineffective, NoVisibility};
    let expected: Vec<&TrustedLocation> = in_force
        .iter()
        .flat_map(|s| s.trusted_locations.iter())
        .collect();
    let bad: Vec<String> = findings
        .iter()
        .filter(|f| f.writability.fails_ism_1487() && expected.contains(&&f.location))
        .map(|f| format!("{} ({:?})", f.location.path, f.writability))
        .collect();
    if !bad.is_empty() {
        return a(
            "ISM-1487",
            Ineffective,
            format!(
                "Trusted Locations writable by unprivileged users: {}",
                bad.join(", ")
            ),
        );
    }
    if in_force.iter().any(|s| !s.trusted_locations_complete) {
        return a(
            "ISM-1487",
            NoVisibility,
            "the Trusted Location inventory is incomplete",
        );
    }
    let count = |l: &TrustedLocation| findings.iter().filter(|f| f.location == *l).count();
    let matched = expected
        .iter()
        .all(|l| count(l) == expected.iter().filter(|e| **e == *l).count())
        && findings.iter().all(|f| expected.contains(&&f.location));
    if matched {
        a(
            "ISM-1487",
            Effective,
            "every Trusted Location is writable only by administrators",
        )
    } else {
        a(
            "ISM-1487",
            NoVisibility,
            "not every Trusted Location was checked exactly once",
        )
    }
}

fn assess_publishers(input: &MacroComplianceInput<'_>) -> IsmAssessment {
    use E8Outcome::{Effective, Ineffective, NoVisibility};
    let Some(store) = input.publisher_store else {
        return a(
            "ISM-1676",
            NoVisibility,
            "the trusted publisher store could not be read",
        );
    };
    let settings = &input.palisade.settings;
    let unreviewed: Vec<&str> = store
        .iter()
        .filter(|e| settings.trusted_publisher(&e.sha256_thumbprint).is_none())
        .map(|e| e.subject.as_str())
        .collect();
    if !unreviewed.is_empty() {
        return a(
            "ISM-1676",
            Ineffective,
            format!(
                "trusted publishers not in the reviewed list: {}",
                unreviewed.join(", ")
            ),
        );
    }
    let now_secs = input.as_of.start().0;
    let expired: Vec<&str> = store
        .iter()
        .filter(|e| e.not_after < now_secs)
        .map(|e| e.subject.as_str())
        .collect();
    if !expired.is_empty() {
        return a(
            "ISM-1676",
            Ineffective,
            format!(
                "expired trusted publisher certificates: {}",
                expired.join(", ")
            ),
        );
    }
    let due = publisher_review_due(settings, input.as_of);
    let due_in_store: Vec<&str> = due
        .iter()
        .filter(|d| {
            settings
                .trusted_publishers
                .get(d.index)
                .is_some_and(|p| store.iter().any(|e| p.matches(&e.sha256_thumbprint)))
        })
        .map(|d| d.name.as_str())
        .collect();
    if !due_in_store.is_empty() {
        return a(
            "ISM-1676",
            Ineffective,
            format!(
                "trusted publishers overdue for review: {}",
                due_in_store.join(", ")
            ),
        );
    }
    a(
        "ISM-1676",
        Effective,
        format!(
            "{} trusted publisher(s), all reviewed within {} days",
            store.len(),
            settings.publisher_review_days
        ),
    )
}

/// Combines per-user assessments into the device view (worst label wins).
#[must_use]
pub fn assess_device(per_user: &[Vec<IsmAssessment>]) -> DeviceMacroCompliance {
    let controls = MACRO_ISM_CONTROLS
        .iter()
        .map(|ism| {
            let worst = per_user
                .iter()
                .filter_map(|u| u.iter().find(|x| x.ism == *ism))
                .max_by_key(|x| x.outcome)
                .cloned();
            worst.unwrap_or_else(|| a(ism, E8Outcome::NoVisibility, "no users were assessed"))
        })
        .collect();
    DeviceMacroCompliance {
        controls,
        users: per_user.len(),
    }
}

#[cfg(test)]
mod tests {
    use palisade_core::platform::{Hive, RegistryValue};
    use palisade_core::test_util::MockRegistry;
    use palisade_fileid::fsctx::acl::EvaluationOptions;
    use palisade_policy::native::os_ids;
    use palisade_policy::scripts::office_macro::{
        Managed, OfficeAppMacroSettings, OfficeMacroPolicyMode, OfficeMacroPolicySettings,
        PackagerPrompt, TrustedMacroPublisher, VbaWarnings, app_trusted_locations_key, value_names,
    };
    use palisade_policy::scripts::{
        ScriptMasterMode, ScriptTypeId, ScriptTypeMode, ScriptTypePolicy,
    };

    use super::*;
    use crate::office::acl::TrustedLocationAclCheck;
    use crate::office::acl::tests::{base_tree, expand};
    use crate::office::inventory::read_effective_settings;
    use crate::office::inventory::tests::{SID, add_location, loaded, set_user};
    use crate::office::policy::{InMemoryOfficePolicyStore, OfficePolicyApplier};

    const THUMB: &str = "abababababababababababababababababababababababababababababababab";

    fn as_of() -> Date {
        Date::parse("2027-03-01").unwrap()
    }

    fn hardened_policy() -> OfficeMacroPolicySettings {
        OfficeMacroPolicySettings {
            mode: OfficeMacroPolicyMode::Enforce,
            defaults: OfficeAppMacroSettings {
                vba_warnings: VbaWarnings::DisableExceptSigned,
                block_internet_macros: Managed::Enabled,
                disable_trusted_locations: Managed::Enabled,
                block_network_trusted_locations: Managed::Enabled,
                disable_unsigned_addins: Managed::Enabled,
                no_trust_bar_for_unsigned: Managed::Enabled,
                packager_prompt: PackagerPrompt::Disallow,
            },
            require_v3_signatures: Managed::Enabled,
            macro_runtime_scan: Managed::Enabled,
            ..Default::default()
        }
    }

    /// Copies what the policy applier wrote into the mock registry.
    fn registry_from(store: &InMemoryOfficePolicyStore) -> MockRegistry {
        let mut reg = loaded();
        for ((_, subkey, name), data) in &store.values {
            reg.set_value(
                Hive::Users,
                &format!("{SID}\\{subkey}"),
                name,
                RegistryValue::Dword(*data),
            );
        }
        reg
    }

    fn palisade(enforce: bool, publishers: Vec<TrustedMacroPublisher>) -> PalisadeMacroControls {
        let mut s = ScriptSettings {
            mode: if enforce {
                ScriptMasterMode::Enforce
            } else {
                ScriptMasterMode::Disabled
            },
            ..Default::default()
        };
        s.amsi.mode = palisade_policy::model::ControlLevel::Enforce;
        s.types.insert(
            ScriptTypeId::parse(ScriptTypeId::OFFICE_MACRO).unwrap(),
            ScriptTypePolicy {
                mode: ScriptTypeMode::Enforce,
                ..Default::default()
            },
        );
        s.office_macro.trusted_publishers = publishers;
        PalisadeMacroControls::from_settings(&s)
    }

    fn reviewed_publisher(date: &str) -> TrustedMacroPublisher {
        TrustedMacroPublisher {
            name: "Finance".to_owned(),
            sha256_thumbprint: THUMB.to_owned(),
            review_owner: None,
            reviewed_on: Date::parse(date),
        }
    }

    fn store_entry() -> PublisherStoreEntry {
        PublisherStoreEntry {
            sha256_thumbprint: THUMB.to_owned(),
            subject: "Finance".to_owned(),
            not_after: Date::parse("2030-01-01").unwrap().start().0,
        }
    }

    fn outcome(list: &[IsmAssessment], ism: &str) -> E8Outcome {
        list.iter().find(|x| x.ism == ism).unwrap().outcome
    }

    #[test]
    fn hardened_device_is_effective_everywhere_but_procedural_control() {
        let mut store = InMemoryOfficePolicyStore::default();
        let report = OfficePolicyApplier::apply(&mut store, SID, &hardened_policy());
        assert!(report.fully_compliant());
        let reg = registry_from(&store);
        let eff = read_effective_settings(&reg, SID, "16.0");
        let pal = palisade(true, vec![reviewed_publisher("2026-12-01")]);
        let entries = [store_entry()];
        let input = MacroComplianceInput {
            settings: Some(&eff),
            installed_apps: &OfficeApp::ALL,
            location_findings: Some(&[]),
            publisher_store: Some(&entries),
            os_macro_win32_rule_enforced: None,
            palisade: &pal,
            as_of: as_of(),
        };
        let user = assess_user(&input);
        assert_eq!(user.len(), MACRO_ISM_CONTROLS.len());
        for ism in MACRO_ISM_CONTROLS {
            let want = match ism {
                "ISM-1890" => E8Outcome::NoVisibility,
                "ISM-1673" => E8Outcome::AlternateControl,
                _ => E8Outcome::Effective,
            };
            assert_eq!(outcome(&user, ism), want, "{ism}: {:?}", user);
        }
    }

    /// Acceptance: a user-writable Trusted Location gives "Ineffective" for ISM-1487.
    #[test]
    fn user_writable_trusted_location_is_ineffective_for_1487() {
        let mut policy = hardened_policy();
        policy.defaults.disable_trusted_locations = Managed::Unmanaged;
        let mut store = InMemoryOfficePolicyStore::default();
        let _ = OfficePolicyApplier::apply(&mut store, SID, &policy);
        let mut reg = registry_from(&store);
        add_location(
            &mut reg,
            os_ids::OFFICE_USER_ROOT,
            OfficeApp::WordProcessor,
            "Location0",
            r"C:\Shared",
        );
        add_location(
            &mut reg,
            os_ids::OFFICE_USER_ROOT,
            OfficeApp::Spreadsheet,
            "Location0",
            r"C:\Templates",
        );
        let eff = read_effective_settings(&reg, SID, "16.0");
        let locations: Vec<_> = eff
            .apps
            .iter()
            .flat_map(|a| a.trusted_locations.clone())
            .collect();
        assert_eq!(locations.len(), 2);

        let mut tree = base_tree();
        let mut check = TrustedLocationAclCheck::new(&mut tree, EvaluationOptions::default());
        let findings = check.check_all(&locations, &expand).unwrap();

        let pal = palisade(true, Vec::new());
        let input = MacroComplianceInput {
            settings: Some(&eff),
            installed_apps: &OfficeApp::ALL,
            location_findings: Some(&findings),
            publisher_store: Some(&[]),
            os_macro_win32_rule_enforced: Some(true),
            palisade: &pal,
            as_of: as_of(),
        };
        let user = assess_user(&input);
        let row = user.iter().find(|x| x.ism == "ISM-1487").unwrap();
        assert_eq!(row.outcome, E8Outcome::Ineffective);
        assert!(row.detail.contains(r"C:\Shared"), "{}", row.detail);
        assert!(!row.detail.contains(r"C:\Templates"));
        assert_eq!(outcome(&user, "ISM-1673"), E8Outcome::Effective);

        let device = assess_device(&[user]);
        assert_eq!(device.outcome("ISM-1487"), Some(E8Outcome::Ineffective));
        assert_eq!(device.controls.len(), MACRO_ISM_CONTROLS.len());

        // Dropping the writable location's finding leaves one location unchecked.
        let safe: Vec<_> = findings
            .iter()
            .filter(|f| f.location.path == r"C:\Templates")
            .cloned()
            .collect();
        let input = MacroComplianceInput {
            location_findings: Some(&safe),
            ..input
        };
        assert_eq!(
            outcome(&assess_user(&input), "ISM-1487"),
            E8Outcome::NoVisibility,
            "one location unchecked"
        );
    }

    #[test]
    fn unmanaged_device_without_palisade_is_ineffective() {
        let reg = loaded();
        let eff = read_effective_settings(&reg, SID, "16.0");
        let pal = palisade(false, Vec::new());
        let input = MacroComplianceInput {
            settings: Some(&eff),
            installed_apps: &[OfficeApp::WordProcessor, OfficeApp::Spreadsheet],
            location_findings: Some(&[]),
            publisher_store: Some(&[]),
            os_macro_win32_rule_enforced: Some(false),
            palisade: &pal,
            as_of: as_of(),
        };
        let user = assess_user(&input);
        for ism in [
            "ISM-1671", "ISM-1488", "ISM-1672", "ISM-1489", "ISM-1673", "ISM-1674", "ISM-1675",
            "ISM-1891", "ISM-1542",
        ] {
            assert_eq!(outcome(&user, ism), E8Outcome::Ineffective, "{ism}");
        }
        // No Trusted Locations configured and none checked: nothing writable.
        assert_eq!(outcome(&user, "ISM-1487"), E8Outcome::Effective);
        // An empty store has nothing to review.
        assert_eq!(outcome(&user, "ISM-1676"), E8Outcome::Effective);
    }

    #[test]
    fn palisade_enforcement_is_an_alternate_control() {
        let reg = loaded();
        let eff = read_effective_settings(&reg, SID, "16.0");
        let pal = palisade(true, Vec::new());
        let input = MacroComplianceInput {
            settings: Some(&eff),
            installed_apps: &OfficeApp::ALL,
            location_findings: None,
            publisher_store: None,
            os_macro_win32_rule_enforced: None,
            palisade: &pal,
            as_of: as_of(),
        };
        let user = assess_user(&input);
        for ism in ["ISM-1671", "ISM-1488", "ISM-1672", "ISM-1673"] {
            assert_eq!(outcome(&user, ism), E8Outcome::AlternateControl, "{ism}");
        }
        assert_eq!(outcome(&user, "ISM-1676"), E8Outcome::NoVisibility);
        assert_eq!(outcome(&user, "ISM-1487"), E8Outcome::NoVisibility);
    }

    #[test]
    fn user_preference_does_not_satisfy_1489() {
        let mut reg = loaded();
        for app in OfficeApp::ALL {
            let usec = palisade_policy::scripts::office_macro::app_security_key(
                os_ids::OFFICE_USER_ROOT,
                "16.0",
                app,
            );
            set_user(
                &mut reg,
                &usec,
                value_names::VBA_WARNINGS,
                RegistryValue::Dword(4),
            );
        }
        let eff = read_effective_settings(&reg, SID, "16.0");
        let pal = palisade(false, Vec::new());
        let input = MacroComplianceInput {
            settings: Some(&eff),
            installed_apps: &OfficeApp::ALL,
            location_findings: Some(&[]),
            publisher_store: Some(&[]),
            os_macro_win32_rule_enforced: None,
            palisade: &pal,
            as_of: as_of(),
        };
        let user = assess_user(&input);
        assert_eq!(outcome(&user, "ISM-1489"), E8Outcome::Ineffective);
        assert_eq!(outcome(&user, "ISM-1671"), E8Outcome::Ineffective);
    }

    #[test]
    fn publisher_review_outcomes() {
        let reg = loaded();
        let eff = read_effective_settings(&reg, SID, "16.0");
        let entries = [store_entry()];
        let run = |pal: &PalisadeMacroControls, store: &[PublisherStoreEntry]| {
            let input = MacroComplianceInput {
                settings: Some(&eff),
                installed_apps: &OfficeApp::ALL,
                location_findings: Some(&[]),
                publisher_store: Some(store),
                os_macro_win32_rule_enforced: None,
                palisade: pal,
                as_of: as_of(),
            };
            assess_user(&input)
                .into_iter()
                .find(|x| x.ism == "ISM-1676")
                .unwrap()
        };
        // In the store but not in the reviewed list.
        assert_eq!(
            run(&palisade(false, Vec::new()), &entries).outcome,
            E8Outcome::Ineffective
        );
        // Reviewed more than a year ago.
        assert_eq!(
            run(
                &palisade(false, vec![reviewed_publisher("2025-12-01")]),
                &entries
            )
            .outcome,
            E8Outcome::Ineffective
        );
        // Recently reviewed.
        assert_eq!(
            run(
                &palisade(false, vec![reviewed_publisher("2026-12-01")]),
                &entries
            )
            .outcome,
            E8Outcome::Effective
        );
        // Expired certificate.
        let expired = [PublisherStoreEntry {
            not_after: 0,
            ..store_entry()
        }];
        let r = run(
            &palisade(false, vec![reviewed_publisher("2026-12-01")]),
            &expired,
        );
        assert_eq!(r.outcome, E8Outcome::Ineffective);
        assert!(r.detail.contains("expired"));
    }

    #[test]
    fn unreadable_settings_and_no_apps() {
        let pal = palisade(true, Vec::new());
        let base = MacroComplianceInput {
            settings: None,
            installed_apps: &OfficeApp::ALL,
            location_findings: None,
            publisher_store: None,
            os_macro_win32_rule_enforced: None,
            palisade: &pal,
            as_of: as_of(),
        };
        assert!(
            assess_user(&base)
                .iter()
                .all(|x| x.outcome == E8Outcome::NoVisibility)
        );
        let reg = loaded();
        let eff = read_effective_settings(&reg, SID, "16.0");
        let none = MacroComplianceInput {
            settings: Some(&eff),
            installed_apps: &[],
            ..base
        };
        assert!(
            assess_user(&none)
                .iter()
                .all(|x| x.outcome == E8Outcome::Effective)
        );
        // The mail client alone runs no document macros.
        let mail = MacroComplianceInput {
            installed_apps: &[OfficeApp::MailClient],
            ..none
        };
        assert!(
            assess_user(&mail)
                .iter()
                .all(|x| x.outcome == E8Outcome::Effective)
        );
    }

    #[test]
    fn device_takes_worst_label_and_reports_no_users() {
        let good = vec![a("ISM-1671", E8Outcome::Effective, "")];
        let bad = vec![a("ISM-1671", E8Outcome::Ineffective, "u2")];
        let alt = vec![a("ISM-1671", E8Outcome::AlternateControl, "")];
        let device = assess_device(&[good, bad, alt]);
        assert_eq!(device.outcome("ISM-1671"), Some(E8Outcome::Ineffective));
        assert_eq!(device.outcome("ISM-1488"), Some(E8Outcome::NoVisibility));
        assert_eq!(device.users, 3);
        let empty = assess_device(&[]);
        assert!(
            empty
                .controls
                .iter()
                .all(|c| c.outcome == E8Outcome::NoVisibility)
        );
        assert!(
            E8Outcome::NoVisibility.worst(E8Outcome::AlternateControl) == E8Outcome::NoVisibility
        );
    }

    /// Sets a user-policy DWORD for every app's security key.
    fn set_all_apps(reg: &mut MockRegistry, name: &str, data: u32) {
        for app in OfficeApp::ALL {
            let sec = palisade_policy::scripts::office_macro::app_security_key(
                os_ids::OFFICE_POLICY_ROOT,
                "16.0",
                app,
            );
            set_user(reg, &sec, name, RegistryValue::Dword(data));
        }
    }

    fn input_for<'a>(
        eff: &'a EffectiveMacroSettings,
        findings: Option<&'a [TrustedLocationFinding]>,
        pal: &'a PalisadeMacroControls,
    ) -> MacroComplianceInput<'a> {
        MacroComplianceInput {
            settings: Some(eff),
            installed_apps: &OfficeApp::ALL,
            location_findings: findings,
            publisher_store: Some(&[]),
            os_macro_win32_rule_enforced: Some(false),
            palisade: pal,
            as_of: as_of(),
        }
    }

    /// `VBAWarnings=4` still runs macros from Trusted Locations, so a
    /// user-writable Trusted Location fails ISM-1487, and the Win32 and V3
    /// controls need their own evidence.
    #[test]
    fn disable_without_notification_does_not_disable_trusted_locations() {
        let mut reg = loaded();
        set_all_apps(&mut reg, value_names::VBA_WARNINGS, 4);
        add_location(
            &mut reg,
            os_ids::OFFICE_USER_ROOT,
            OfficeApp::Spreadsheet,
            "Location0",
            r"C:\Shared",
        );
        let eff = read_effective_settings(&reg, SID, "16.0");
        let locations = eff
            .app(OfficeApp::Spreadsheet)
            .unwrap()
            .trusted_locations
            .clone();
        let mut tree = base_tree();
        let mut check = TrustedLocationAclCheck::new(&mut tree, EvaluationOptions::default());
        let findings = check.check_all(&locations, &expand).unwrap();
        let pal = palisade(false, Vec::new());
        let user = assess_user(&input_for(&eff, Some(&findings), &pal));
        assert_eq!(outcome(&user, "ISM-1487"), E8Outcome::Ineffective);
        assert_eq!(outcome(&user, "ISM-1673"), E8Outcome::Ineffective);
        assert_eq!(outcome(&user, "ISM-1891"), E8Outcome::Ineffective);
        // Notification-free disablement still satisfies the macro-disable controls.
        assert_eq!(outcome(&user, "ISM-1671"), E8Outcome::Effective);
        assert_eq!(outcome(&user, "ISM-1488"), E8Outcome::Effective);

        // Disabling the Trusted Locations as well leaves no macro path.
        let mut reg = loaded();
        set_all_apps(&mut reg, value_names::VBA_WARNINGS, 4);
        for app in OfficeApp::ALL {
            let tl = app_trusted_locations_key(os_ids::OFFICE_POLICY_ROOT, "16.0", app);
            set_user(
                &mut reg,
                &tl,
                value_names::ALL_LOCATIONS_DISABLED,
                RegistryValue::Dword(1),
            );
        }
        let eff = read_effective_settings(&reg, SID, "16.0");
        let user = assess_user(&input_for(&eff, None, &pal));
        for ism in ["ISM-1487", "ISM-1673", "ISM-1891"] {
            assert_eq!(outcome(&user, ism), E8Outcome::Effective, "{ism}");
        }
    }

    /// The desktop publishing app has the internet-macro policy: without it,
    /// ISM-1488 is not effective.
    #[test]
    fn publisher_without_internet_block_is_not_effective_for_1488() {
        let mut reg = loaded();
        let sec = palisade_policy::scripts::office_macro::app_security_key(
            os_ids::OFFICE_POLICY_ROOT,
            "16.0",
            OfficeApp::DesktopPublishing,
        );
        let pal = palisade(false, Vec::new());
        let only_publisher = |eff: &EffectiveMacroSettings| {
            let input = MacroComplianceInput {
                installed_apps: &[OfficeApp::DesktopPublishing],
                ..input_for(eff, None, &pal)
            };
            outcome(&assess_user(&input), "ISM-1488")
        };
        let eff = read_effective_settings(&reg, SID, "16.0");
        assert_eq!(only_publisher(&eff), E8Outcome::Ineffective);
        set_user(
            &mut reg,
            &sec,
            value_names::BLOCK_INTERNET,
            RegistryValue::Dword(1),
        );
        let eff = read_effective_settings(&reg, SID, "16.0");
        assert_eq!(only_publisher(&eff), E8Outcome::Effective);
    }

    /// ISM-1487 needs exactly one finding per expected location, matched by
    /// identity: a duplicate or unrelated finding cannot offset a missing one.
    #[test]
    fn location_findings_are_matched_by_identity() {
        let mut reg = loaded();
        for (app, path) in [
            (OfficeApp::WordProcessor, r"C:\Templates"),
            (OfficeApp::Spreadsheet, r"C:\Templates\Finance"),
        ] {
            add_location(&mut reg, os_ids::OFFICE_USER_ROOT, app, "Location0", path);
        }
        let eff = read_effective_settings(&reg, SID, "16.0");
        let locations: Vec<_> = eff
            .apps
            .iter()
            .flat_map(|a| a.trusted_locations.clone())
            .collect();
        let mut tree = base_tree();
        let mut check = TrustedLocationAclCheck::new(&mut tree, EvaluationOptions::default());
        let findings = check.check_all(&locations, &expand).unwrap();
        let pal = palisade(false, Vec::new());
        let run = |f: &[TrustedLocationFinding]| {
            outcome(&assess_user(&input_for(&eff, Some(f), &pal)), "ISM-1487")
        };
        assert_eq!(run(&findings), E8Outcome::Effective);

        // Two findings for one location and none for the other.
        let doubled = vec![findings[0].clone(), findings[0].clone()];
        assert_eq!(run(&doubled), E8Outcome::NoVisibility);
        // A finding for a location outside the inventory offsets nothing.
        let mut stranger = findings[0].clone();
        stranger.location.key = "Location7".to_owned();
        assert_eq!(
            run(&[findings[0].clone(), stranger.clone()]),
            E8Outcome::NoVisibility
        );
        // An extra finding on top of a complete set is unexpected too.
        let mut extra = findings.clone();
        extra.push(stranger.clone());
        assert_eq!(run(&extra), E8Outcome::NoVisibility);
        // A writable unrelated finding does not fail the user's locations.
        stranger.writability = crate::office::acl::LocationWritability::UserWritable;
        let mut with_bad_stranger = findings.clone();
        with_bad_stranger.push(stranger);
        assert_eq!(run(&with_bad_stranger), E8Outcome::NoVisibility);
        // A subfolder setting that differs is another location.
        let mut other_scope = findings.clone();
        other_scope[1].location.allow_subfolders = false;
        assert_eq!(run(&other_scope), E8Outcome::NoVisibility);
    }

    /// An inventory cut short at the per-scope cap is not verified.
    #[test]
    fn incomplete_location_inventory_is_no_visibility() {
        let mut reg = loaded();
        for i in 0..=crate::office::inventory::MAX_LOCATIONS_PER_SCOPE {
            add_location(
                &mut reg,
                os_ids::OFFICE_USER_ROOT,
                OfficeApp::WordProcessor,
                &format!("Location{i:03}"),
                r"C:\Templates",
            );
        }
        let eff = read_effective_settings(&reg, SID, "16.0");
        let word = eff.app(OfficeApp::WordProcessor).unwrap();
        assert!(!word.trusted_locations_complete);
        let mut tree = base_tree();
        let mut check = TrustedLocationAclCheck::new(&mut tree, EvaluationOptions::default());
        let findings = check.check_all(&word.trusted_locations, &expand).unwrap();
        let pal = palisade(false, Vec::new());
        let row = assess_user(&input_for(&eff, Some(&findings), &pal))
            .into_iter()
            .find(|x| x.ism == "ISM-1487")
            .unwrap();
        assert_eq!(row.outcome, E8Outcome::NoVisibility);
        assert!(row.detail.contains("incomplete"), "{}", row.detail);
    }

    /// Settings that could not be read leave controls unverified, never
    /// effective through a lower-precedence value and never a firm failure.
    #[test]
    fn unreadable_settings_are_no_visibility() {
        let reg = MockRegistry::new();
        let eff = read_effective_settings(&reg, SID, "16.0");
        assert!(!eff.errors.is_empty());
        let pal = palisade(false, Vec::new());
        let user = assess_user(&input_for(&eff, Some(&[]), &pal));
        for ism in [
            "ISM-1671", "ISM-1488", "ISM-1672", "ISM-1489", "ISM-1673", "ISM-1674", "ISM-1675",
            "ISM-1891", "ISM-1487", "ISM-1542",
        ] {
            assert_eq!(outcome(&user, ism), E8Outcome::NoVisibility, "{ism}");
        }

        // A machine-policy `VBAWarnings=4` behind an unreadable user policy
        // is not taken as disabling macros.
        let mut reg = loaded();
        let word_pol = palisade_policy::scripts::office_macro::app_security_key(
            os_ids::OFFICE_POLICY_ROOT,
            "16.0",
            OfficeApp::WordProcessor,
        );
        reg.set_value(
            Hive::LocalMachine,
            &word_pol,
            value_names::VBA_WARNINGS,
            RegistryValue::Dword(4),
        );
        let failing = format!("{SID}\\{word_pol}\\{}", value_names::VBA_WARNINGS);
        let eff = read_effective_settings(
            &crate::office::inventory::tests::FailUnder(&reg, &failing),
            SID,
            "16.0",
        );
        let input = MacroComplianceInput {
            installed_apps: &[OfficeApp::WordProcessor],
            ..input_for(&eff, Some(&[]), &pal)
        };
        let user = assess_user(&input);
        for ism in ["ISM-1671", "ISM-1489", "ISM-1674"] {
            assert_eq!(outcome(&user, ism), E8Outcome::NoVisibility, "{ism}");
        }
        assert!(
            user.iter()
                .find(|x| x.ism == "ISM-1671")
                .unwrap()
                .detail
                .contains("could not be read")
        );
    }

    #[test]
    fn trusted_locations_disabled_by_policy_are_effective_without_scan() {
        let mut reg = loaded();
        for app in OfficeApp::ALL {
            let tl = app_trusted_locations_key(os_ids::OFFICE_POLICY_ROOT, "16.0", app);
            set_user(
                &mut reg,
                &tl,
                value_names::ALL_LOCATIONS_DISABLED,
                RegistryValue::Dword(1),
            );
        }
        let eff = read_effective_settings(&reg, SID, "16.0");
        let pal = palisade(false, Vec::new());
        let input = MacroComplianceInput {
            settings: Some(&eff),
            installed_apps: &OfficeApp::ALL,
            location_findings: None,
            publisher_store: Some(&[]),
            os_macro_win32_rule_enforced: None,
            palisade: &pal,
            as_of: as_of(),
        };
        assert_eq!(
            outcome(&assess_user(&input), "ISM-1487"),
            E8Outcome::Effective
        );
    }
}
