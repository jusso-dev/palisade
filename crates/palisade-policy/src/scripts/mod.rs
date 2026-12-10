//! Script type registry, interpreter identification, command-line script target
//! extraction, per-type mode resolution, PowerShell & AMSI settings, child-process
//! templates, the mandatory LOLBin hardening pack, and office suite macro controls
//! (#92, #94, #95, #96, #97, #98, #99, #100, #101).

#![forbid(unsafe_code)]

pub mod amsi_rules;
pub mod child_process;
pub mod extractor;
pub mod lolbin;
pub mod mode;
pub mod office_macro;
pub mod powershell;
pub mod processor;
pub mod registry;
pub mod settings;

pub use amsi_rules::{
    AmsiAppScope, AmsiContentPack, ContentEvaluation, ContentRule, ContentRuleAction,
    ContentRuleMatch, DotNetReflectionSettings, builtin_dynamic_code_pack, evaluate_content_rules,
    normalize_powershell_content,
};
pub use child_process::{
    ChildProcessAction, ChildProcessRule, LineageScope, ProcessLineageCondition,
    ProtectedDescendantConfig, builtin_child_process_rule_set, builtin_child_process_templates,
};
pub use extractor::{
    ExtractedTarget, TargetKind, extract_for_kind, extract_for_processor, parse_unix_shebang,
};
pub use lolbin::{
    LOLBIN_PACK_ID, LOLBIN_PACK_VERSION, LolbinEntry, LolbinPack, LolbinSource, LolbinSubPackId,
};
pub use mode::{
    EffectiveScriptMode, ScriptMasterMode, ScriptModeResolution, ScriptTypeMode,
    resolve_effective_mode,
};
pub use office_macro::{
    DocumentOrigin, MacroBlockReason, MacroDecision, MacroSigner, MacroVerdict, OfficeApp,
    OfficeAppMacroSettings, OfficeMacroPolicyMode, OfficeMacroPolicySettings, OfficeMacroSettings,
    OfficePolicyValue, TrustedMacroPublisher, builtin_office_macro_pack, decide_macro_execution,
    evaluate_macro_content, normalize_vba_content, publisher_review_due,
};
pub use powershell::{
    BUILTIN_ARGUMENT_PACK_VERSION, CustomPsHostAction, InteractivePowerShellPolicy,
    PowerShellLanguageMode, PowerShellSettings, UntrustedScriptAction, builtin_argument_rule_set,
};
pub use processor::{
    ArgExtractorKind, ContentClassifier, MatchedAttribute, NoopClassifier, Processor,
    ProcessorCandidate, ProcessorClass, ProcessorMatch, ProcessorSigner, builtin_processors,
    identify_processor,
};
pub use registry::{
    BUILTIN_REGISTRY_VERSION, DefinitionKind, IsmCategory, ReadAsExecuteOverride, RegistryIssue,
    ScriptPlatform, ScriptRegistry, ScriptType, ScriptTypeId,
};
pub use settings::{
    AmsiSettings, CmdMode, CmdSettings, JavaMode, JavaSettings, MsiSettings, OsLoggingMode,
    OsLoggingSettings, PsScriptBlockLoggingMode, PythonMode, PythonSettings, ScriptSettings,
    ScriptTypePolicy, WshSettings,
};
