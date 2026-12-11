//! Validation of `settings.memory_protection` (#108).

use crate::model::PolicyDocument;

use super::{ErrorCode, Validator};

impl Validator {
    pub(super) fn memory_protection(&mut self, doc: &PolicyDocument) {
        let Some(ref cfg) = doc.policy.settings.memory_protection else {
            return;
        };
        let base = "/policy/settings/memory_protection";
        for f in cfg.validate() {
            let code = if f.error {
                ErrorCode::InvalidMemoryProtection
            } else {
                ErrorCode::MemoryProtectionAdvice
            };
            self.push(code, &format!("{base}{}", f.path), f.message);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::memory::{
        CompatibilityEntry, FeatureMode, ImageMatcher, MemoryFeature, MemoryProtectionSettings,
    };
    use crate::test_util::PolicyBuilder;

    use super::ErrorCode;

    #[test]
    fn memory_protection_findings_reach_the_validator() {
        let mut doc = PolicyBuilder::new().build();
        doc.policy.settings.memory_protection = Some(MemoryProtectionSettings::recommended());
        let valid = doc
            .clone()
            .validate()
            .expect("recommended settings are valid");
        assert!(
            !valid
                .warnings()
                .iter()
                .any(|w| w.code == ErrorCode::MemoryProtectionAdvice)
        );

        let mut mp = MemoryProtectionSettings::recommended();
        mp.features
            .insert(MemoryFeature::DynamicCodeProhibit, FeatureMode::Enforce);
        doc.policy.settings.memory_protection = Some(mp.clone());
        let valid = doc.clone().validate().expect("a warning does not reject");
        assert!(valid.warnings().iter().any(|w| {
            w.code == ErrorCode::MemoryProtectionAdvice
                && w.path == "/policy/settings/memory_protection/features/dynamic_code_prohibit"
        }));

        mp.compatibility.push(CompatibilityEntry {
            id: "browser".into(),
            matcher: ImageMatcher::FileName {
                name: "browser.exe".into(),
            },
            features: Default::default(),
            reason: "own sandbox".into(),
        });
        doc.policy.settings.memory_protection = Some(mp);
        let errors = doc
            .validate()
            .expect_err("a name-only compatibility entry is rejected");
        assert!(errors.iter().any(|e| {
            e.code == ErrorCode::InvalidMemoryProtection
                && e.path == "/policy/settings/memory_protection/compatibility/0/matcher"
        }));
    }
}
