//! Runtime guard for the `office_macro` pseudo-type (#101).
//!
//! AMSI VBA and XLM scans arrive from the office suite process through the
//! #96 provider. The guard keeps only scans whose AMSI `appName` belongs to
//! the VBA scope. It resolves the document from the AMSI content name, or
//! reports it as unknown, then decides the scan with
//! [`decide_macro_execution`] and builds a `macro_execution` event.

#![forbid(unsafe_code)]

use palisade_policy::model::ControlLevel;
use palisade_policy::scripts::office_macro::{
    DocumentOrigin, MacroBlockReason, MacroDecision, MacroSigner, OfficeApp, OfficeMacroSettings,
    decide_macro_execution, evaluate_macro_content,
};
use palisade_policy::scripts::{
    AmsiAppScope, ContentRule, EffectiveScriptMode, ScriptSettings, ScriptTypeId,
};
use serde::{Deserialize, Serialize};

use crate::scripts::amsi::AmsiScanResult;

/// One AMSI scan from an office suite process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacroScanRequest<'a> {
    /// AMSI `AMSI_ATTRIBUTE_APP_NAME` (for example `Office_VBA` or `Excel4`).
    pub app_name: &'a str,
    /// AMSI `AMSI_ATTRIBUTE_CONTENT_NAME`, usually the document path when the host provides it.
    pub content_name: Option<&'a str>,
    /// Image path or name of the scanning process, if known.
    pub process_image: Option<&'a str>,
    /// Host process ID.
    pub pid: u32,
    /// Raw macro content (source text or the runtime call log).
    pub content: &'a str,
    /// The VBA project's signature, when it is signed.
    pub signer: Option<MacroSigner>,
}

/// A document resolved from a macro scan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedDocument {
    /// SHA-256 of the document, when the agent could hash it.
    pub sha256: Option<String>,
    /// Mark-of-the-Web and Palisade origin of the document (#115).
    pub origin: DocumentOrigin,
}

/// Looks up the document behind a macro scan.
pub trait DocumentResolver {
    /// Resolves `path`: hashes it and reads its Mark-of-the-Web and Palisade
    /// origin. Returns `None` if the document cannot be read.
    fn resolve(&self, path: &str) -> Option<ResolvedDocument>;
}

/// A [`DocumentResolver`] that never resolves anything.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullDocumentResolver;

impl DocumentResolver for NullDocumentResolver {
    fn resolve(&self, _path: &str) -> Option<ResolvedDocument> {
        None
    }
}

/// The `macro_execution` event (#101).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacroExecutionEvent {
    /// Office suite application, when it can be identified.
    pub office_app: Option<OfficeApp>,
    /// AMSI app name as reported.
    pub amsi_app_name: String,
    /// Host process ID.
    pub pid: u32,
    /// Document path from the AMSI content name, or `None` when unknown.
    pub document_path: Option<String>,
    /// SHA-256 of the document, when hashed on the agent.
    pub document_sha256: Option<String>,
    /// Mark-of-the-Web zone of the document, if any.
    pub document_motw_zone: Option<u32>,
    /// Whether Palisade's origin metadata records an internet source (#115).
    pub document_palisade_internet_origin: bool,
    /// Whether the document is treated as internet-origin.
    pub document_internet_origin: bool,
    /// The VBA project's signer, if signed.
    pub signer: Option<MacroSigner>,
    /// Whether the signer is a policy-approved trusted publisher.
    pub trusted_publisher: bool,
    /// IDs of every matched content rule.
    pub matched_rule_ids: Vec<String>,
    /// Reasons the macro was or would be blocked.
    pub block_reasons: Vec<MacroBlockReason>,
    /// The decision.
    pub decision: MacroDecision,
    /// SHA-256 of the normalised macro content.
    pub content_sha256: String,
    /// The `office_macro` mode in force.
    pub mode: EffectiveScriptMode,
}

impl MacroExecutionEvent {
    /// The AMSI result the provider returns for this event.
    #[must_use]
    pub const fn amsi_result(&self) -> AmsiScanResult {
        match self.decision {
            MacroDecision::Block => AmsiScanResult::Detected,
            MacroDecision::Allow | MacroDecision::AuditBlock => AmsiScanResult::NotDetected,
        }
    }
}

/// The `office_macro` runtime guard.
#[derive(Clone, Debug)]
pub struct OfficeMacroGuard {
    mode: EffectiveScriptMode,
    settings: OfficeMacroSettings,
    rules: Vec<ContentRule>,
}

impl OfficeMacroGuard {
    /// Builds the guard from script settings.
    ///
    /// The mode is the `office_macro` type mode within the master ceiling
    /// (#92), capped by `scripts.amsi.mode`: `off` disables the guard, because
    /// macro content then never reaches Palisade, and `audit` keeps it
    /// report-only even when the master and type modes enforce. Rules are the
    /// built-in macro pack plus `scripts.amsi.content_rules` scoped to VBA or
    /// any host.
    #[must_use]
    pub fn from_settings(settings: &ScriptSettings) -> Self {
        let ceiling = match settings.amsi.mode {
            ControlLevel::Off => EffectiveScriptMode::Disabled,
            ControlLevel::Audit => EffectiveScriptMode::Audit,
            ControlLevel::Enforce => EffectiveScriptMode::Enforce,
        };
        let mode = ScriptTypeId::parse(ScriptTypeId::OFFICE_MACRO)
            .map_or(EffectiveScriptMode::Disabled, |id| {
                settings.effective_mode_for(&id).effective.min(ceiling)
            });
        Self {
            mode,
            settings: settings.office_macro.clone(),
            rules: settings
                .office_macro
                .content_rules(&settings.amsi.content_rules),
        }
    }

    /// The `office_macro` mode in force.
    #[must_use]
    pub const fn mode(&self) -> EffectiveScriptMode {
        self.mode
    }

    /// Whether an enabled `block` rule with id `rule_id` is in force.
    #[must_use]
    pub fn has_block_rule(&self, rule_id: &str) -> bool {
        self.rules.iter().any(|r| {
            r.enabled
                && r.id == rule_id
                && r.action == palisade_policy::scripts::ContentRuleAction::Block
        })
    }

    /// Decides one AMSI scan. Returns `None` if the scan is not a VBA or XLM
    /// scan, so other guards handle it. Content longer than the normaliser's
    /// limit is never allowed as clean: the verdict carries
    /// [`MacroBlockReason::ContentTruncated`] and blocks (or audits) per mode.
    #[must_use]
    pub fn scan(
        &self,
        req: &MacroScanRequest<'_>,
        resolver: &dyn DocumentResolver,
    ) -> Option<MacroExecutionEvent> {
        if !AmsiAppScope::Vba.matches_app_name(req.app_name) {
            return None;
        }
        let document_path = req.content_name.and_then(document_path_from_content_name);
        let resolved = document_path
            .as_deref()
            .and_then(|p| resolver.resolve(p))
            .unwrap_or_default();
        let content = evaluate_macro_content(req.app_name, req.content, &self.rules);
        let verdict = decide_macro_execution(
            self.mode,
            &self.settings,
            resolved.origin,
            req.signer.as_ref(),
            &content,
        );
        Some(MacroExecutionEvent {
            office_app: office_app_for(req),
            amsi_app_name: req.app_name.to_owned(),
            pid: req.pid,
            document_path,
            document_sha256: resolved.sha256,
            document_motw_zone: resolved.origin.motw_zone,
            document_palisade_internet_origin: resolved.origin.palisade_internet_origin,
            document_internet_origin: resolved.origin.is_internet(),
            signer: req.signer.clone(),
            trusted_publisher: verdict.trusted_publisher,
            matched_rule_ids: verdict.matched_rule_ids,
            block_reasons: verdict.reasons,
            decision: verdict.decision,
            content_sha256: content.normalised_sha256,
            mode: self.mode,
        })
    }
}

fn office_app_for(req: &MacroScanRequest<'_>) -> Option<OfficeApp> {
    req.process_image
        .and_then(OfficeApp::from_image)
        .or_else(|| {
            // XLM macros only run in the spreadsheet.
            let lower = req.app_name.to_ascii_lowercase();
            (lower.contains("excel") || lower.contains("xlm")).then_some(OfficeApp::Spreadsheet)
        })
}

/// The document path in an AMSI content name, if it names an absolute
/// Windows path (`C:\...` or `\\server\share\...`). Anything else, such as a
/// module name, is unknown.
#[must_use]
pub fn document_path_from_content_name(name: &str) -> Option<String> {
    let name = name.trim();
    if name.len() > 32_767 || name.contains('\0') {
        return None;
    }
    let b = name.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    let unc = name.starts_with(r"\\") && name.len() > 2;
    (drive || unc).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use palisade_policy::scripts::office_macro::{TrustedMacroPublisher, decide_macro_execution};
    use palisade_policy::scripts::{
        ContentRuleAction, ContentRuleMatch, ScriptMasterMode, ScriptTypeMode, ScriptTypePolicy,
    };

    use super::*;

    const DOC: &str = r"C:\Users\alice\Downloads\invoice.docm";

    struct MapResolver(BTreeMap<String, ResolvedDocument>);

    impl DocumentResolver for MapResolver {
        fn resolve(&self, path: &str) -> Option<ResolvedDocument> {
            self.0.get(path).cloned()
        }
    }

    fn resolver(zone: Option<u32>) -> MapResolver {
        let mut m = BTreeMap::new();
        m.insert(
            DOC.to_owned(),
            ResolvedDocument {
                sha256: Some("ab".repeat(32)),
                origin: DocumentOrigin {
                    motw_zone: zone,
                    palisade_internet_origin: false,
                },
            },
        );
        MapResolver(m)
    }

    fn settings(master: ScriptMasterMode, macro_mode: ScriptTypeMode) -> ScriptSettings {
        let mut s = ScriptSettings {
            mode: master,
            ..Default::default()
        };
        s.amsi.mode = ControlLevel::Enforce;
        s.types.insert(
            ScriptTypeId::parse(ScriptTypeId::OFFICE_MACRO).unwrap(),
            ScriptTypePolicy {
                mode: macro_mode,
                ..Default::default()
            },
        );
        s
    }

    fn request<'a>(content: &'a str, signer: Option<MacroSigner>) -> MacroScanRequest<'a> {
        MacroScanRequest {
            app_name: "Office_VBA",
            content_name: Some(DOC),
            process_image: Some(r"C:\Program Files\Suite\WINWORD.EXE"),
            pid: 4242,
            content,
            signer,
        }
    }

    /// Acceptance: `office_macro=enforce` with a rule blocking
    /// `CreateObject("WScript.Shell")` blocks a test macro and the event
    /// carries the document path.
    #[test]
    fn enforce_blocks_wscript_shell_and_reports_document_path() {
        let mut s = settings(ScriptMasterMode::Enforce, ScriptTypeMode::Enforce);
        s.office_macro.builtin_macro_pack = false;
        s.amsi.content_rules.push(ContentRule {
            id: "org.block_wscript_shell".to_owned(),
            name: "Block WScript.Shell from macros".to_owned(),
            scope: AmsiAppScope::Vba,
            matcher: ContentRuleMatch::Literal {
                needle: r#"createobject("wscript.shell")"#.to_owned(),
            },
            action: ContentRuleAction::Block,
            mitre_tags: Vec::new(),
            enabled: true,
        });
        let guard = OfficeMacroGuard::from_settings(&s);
        assert_eq!(guard.mode(), EffectiveScriptMode::Enforce);
        let macro_src = "Sub AutoOpen()\r\n  Set sh = CreateObject( \"WScript.Shell\" )\r\n  sh.Run \"calc\"\r\nEnd Sub";
        let event = guard
            .scan(&request(macro_src, None), &resolver(Some(0)))
            .unwrap();
        assert_eq!(event.decision, MacroDecision::Block);
        assert_eq!(event.amsi_result(), AmsiScanResult::Detected);
        assert_eq!(event.document_path.as_deref(), Some(DOC));
        assert_eq!(
            event.document_sha256.as_deref(),
            Some("ab".repeat(32).as_str())
        );
        assert_eq!(event.office_app, Some(OfficeApp::WordProcessor));
        assert_eq!(event.matched_rule_ids, ["org.block_wscript_shell"]);
        assert_eq!(event.pid, 4242);
    }

    #[test]
    fn master_ceiling_limits_macro_mode_to_audit() {
        let guard = OfficeMacroGuard::from_settings(&settings(
            ScriptMasterMode::Audit,
            ScriptTypeMode::Enforce,
        ));
        assert_eq!(guard.mode(), EffectiveScriptMode::Audit);
        let event = guard
            .scan(&request(r#"Shell("cmd")"#, None), &resolver(None))
            .unwrap();
        assert_eq!(event.decision, MacroDecision::AuditBlock);
        assert_eq!(event.amsi_result(), AmsiScanResult::NotDetected);
    }

    #[test]
    fn amsi_off_disables_macro_guard() {
        let mut s = settings(ScriptMasterMode::Enforce, ScriptTypeMode::Enforce);
        s.amsi.mode = ControlLevel::Off;
        let guard = OfficeMacroGuard::from_settings(&s);
        assert_eq!(guard.mode(), EffectiveScriptMode::Disabled);
        let event = guard
            .scan(&request(r#"Shell("cmd")"#, None), &resolver(Some(3)))
            .unwrap();
        assert_eq!(event.decision, MacroDecision::Allow);
    }

    #[test]
    fn internet_origin_unsigned_macro_is_blocked_unless_trusted_publisher() {
        let thumb = "cd".repeat(32);
        let mut s = settings(ScriptMasterMode::Enforce, ScriptTypeMode::Enforce);
        s.office_macro
            .trusted_publishers
            .push(TrustedMacroPublisher {
                name: "Finance".to_owned(),
                sha256_thumbprint: thumb.clone(),
                review_owner: None,
                reviewed_on: None,
            });
        let guard = OfficeMacroGuard::from_settings(&s);
        let benign = "Sub Total()\r\n MsgBox 1\r\nEnd Sub";

        let unsigned = guard
            .scan(&request(benign, None), &resolver(Some(3)))
            .unwrap();
        assert_eq!(unsigned.decision, MacroDecision::Block);
        assert!(unsigned.document_internet_origin);
        assert_eq!(unsigned.document_motw_zone, Some(3));
        assert_eq!(
            unsigned.block_reasons,
            [MacroBlockReason::InternetOriginUnsigned]
        );

        let signed = MacroSigner {
            subject: "CN=Finance".to_owned(),
            sha256_thumbprint: thumb,
            v3: true,
        };
        let ok = guard
            .scan(&request(benign, Some(signed)), &resolver(Some(3)))
            .unwrap();
        assert_eq!(ok.decision, MacroDecision::Allow);
        assert!(ok.trusted_publisher);
    }

    #[test]
    fn unknown_document_path_falls_back_to_none() {
        let guard = OfficeMacroGuard::from_settings(&settings(
            ScriptMasterMode::Enforce,
            ScriptTypeMode::Enforce,
        ));
        let mut req = request("MsgBox 1", None);
        req.content_name = Some("Module1");
        let event = guard.scan(&req, &NullDocumentResolver).unwrap();
        assert_eq!(event.document_path, None);
        assert_eq!(event.document_sha256, None);
        assert_eq!(event.decision, MacroDecision::Allow);
    }

    #[test]
    fn non_macro_scans_are_ignored() {
        let guard = OfficeMacroGuard::from_settings(&settings(
            ScriptMasterMode::Enforce,
            ScriptTypeMode::Enforce,
        ));
        let mut req = request("Get-ChildItem", None);
        req.app_name = "PowerShell_7";
        assert!(guard.scan(&req, &NullDocumentResolver).is_none());
    }

    #[test]
    fn xlm_scan_maps_to_spreadsheet() {
        let guard = OfficeMacroGuard::from_settings(&settings(
            ScriptMasterMode::Enforce,
            ScriptTypeMode::Enforce,
        ));
        let req = MacroScanRequest {
            app_name: "Excel4",
            content_name: None,
            process_image: None,
            pid: 1,
            content: r#"=EXEC("calc.exe")"#,
            signer: None,
        };
        let event = guard.scan(&req, &NullDocumentResolver).unwrap();
        assert_eq!(event.office_app, Some(OfficeApp::Spreadsheet));
        assert_eq!(event.decision, MacroDecision::Block);
        assert!(guard.has_block_rule("macro.xlm.exec_call_register"));
    }

    #[test]
    fn content_name_paths_are_recognised() {
        assert!(document_path_from_content_name(DOC).is_some());
        assert!(document_path_from_content_name(r"\\srv\share\a.xlsm").is_some());
        for bad in ["Module1", "", r"\\", "C:", "relative\\a.docm", "a\0b"] {
            assert_eq!(document_path_from_content_name(bad), None, "{bad}");
        }
    }

    /// `scripts.amsi.mode = audit` keeps the guard report-only even when the
    /// master and type modes enforce; `off` disables it.
    #[test]
    fn amsi_audit_mode_caps_the_guard() {
        let mut s = settings(ScriptMasterMode::Enforce, ScriptTypeMode::Enforce);
        s.amsi.mode = ControlLevel::Audit;
        let guard = OfficeMacroGuard::from_settings(&s);
        assert_eq!(guard.mode(), EffectiveScriptMode::Audit);
        let event = guard
            .scan(&request(r#"Shell("cmd")"#, None), &NullDocumentResolver)
            .unwrap();
        assert_eq!(event.decision, MacroDecision::AuditBlock);
        assert_eq!(event.amsi_result(), AmsiScanResult::NotDetected);
        assert_eq!(event.mode, EffectiveScriptMode::Audit);

        // The ceiling never raises a lower type mode.
        let mut s = settings(ScriptMasterMode::Enforce, ScriptTypeMode::Audit);
        s.amsi.mode = ControlLevel::Enforce;
        assert_eq!(
            OfficeMacroGuard::from_settings(&s).mode(),
            EffectiveScriptMode::Audit
        );
        s.amsi.mode = ControlLevel::Audit;
        assert_eq!(
            OfficeMacroGuard::from_settings(&s).mode(),
            EffectiveScriptMode::Audit
        );
        s.amsi.mode = ControlLevel::Off;
        assert_eq!(
            OfficeMacroGuard::from_settings(&s).mode(),
            EffectiveScriptMode::Disabled
        );
    }

    /// Padding past the normaliser's limit cannot hide a call: the scan is
    /// incomplete, so the guard blocks instead of returning a clean result.
    #[test]
    fn oversized_scan_is_not_allowed_as_clean() {
        let s = settings(ScriptMasterMode::Enforce, ScriptTypeMode::Enforce);
        let guard = OfficeMacroGuard::from_settings(&s);
        let padded = format!(
            "{}Shell(\"cmd\")",
            " ".repeat(palisade_policy::scripts::office_macro::MAX_MACRO_NORMALIZE_BYTES)
        );
        let event = guard
            .scan(&request(&padded, None), &NullDocumentResolver)
            .unwrap();
        assert_eq!(event.decision, MacroDecision::Block);
        assert_eq!(event.amsi_result(), AmsiScanResult::Detected);
        assert_eq!(event.block_reasons, [MacroBlockReason::ContentTruncated]);
    }

    #[test]
    fn decision_matches_policy_crate() {
        // The guard is a thin wrapper: same inputs, same verdict.
        let s = settings(ScriptMasterMode::Enforce, ScriptTypeMode::Enforce);
        let guard = OfficeMacroGuard::from_settings(&s);
        let rules = s.office_macro.content_rules(&s.amsi.content_rules);
        let content = evaluate_macro_content("Office_VBA", "URLDownloadToFile 0,a,b,0,0", &rules);
        let direct = decide_macro_execution(
            EffectiveScriptMode::Enforce,
            &s.office_macro,
            DocumentOrigin::default(),
            None,
            &content,
        );
        let event = guard
            .scan(
                &request("URLDownloadToFile 0,a,b,0,0", None),
                &NullDocumentResolver,
            )
            .unwrap();
        assert_eq!(event.decision, direct.decision);
        assert_eq!(event.block_reasons, direct.reasons);
    }
}
