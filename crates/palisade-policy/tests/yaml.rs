//! YAML policy language against the committed JSON Schema, example policies, and fixtures (#190).

#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use palisade_core::path::VolumeMap;
use palisade_policy::condition::CompiledMatch;
use palisade_policy::context::{Date, EvaluationContext, IntegrityLevel, Weekday};
use palisade_policy::dsl::{self, Limits, SCHEMA_HEADER};
use palisade_policy::facts::{
    ObjectFacts, PathFact, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use palisade_policy::model::{ActionKind, Field, PolicyDocument};
use palisade_policy::ops::EvalContext;
use palisade_policy::schema;

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}
fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap().replace("\r\n", "\n")
}

struct CompiledSchema {
    schemas: boon::Schemas,
    index: boon::SchemaIndex,
}

impl CompiledSchema {
    fn committed() -> Self {
        let text = fs::read_to_string(manifest_dir().join("../../schemas/policy/v1.json")).unwrap();
        let (mut schemas, mut compiler) = (boon::Schemas::new(), boon::Compiler::new());
        compiler.enable_format_assertions();
        compiler
            .add_resource(schema::SCHEMA_ID, serde_json::from_str(&text).unwrap())
            .unwrap();
        let index = compiler.compile(schema::SCHEMA_ID, &mut schemas).unwrap();
        Self { schemas, index }
    }
    fn is_valid(&self, instance: &serde_json::Value) -> Result<(), String> {
        self.schemas
            .validate(instance, self.index)
            .map_err(|e| format!("{e:#}"))
    }
}

fn files(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut paths: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == ext))
        .collect();
    paths.sort();
    assert!(!paths.is_empty(), "no .{ext} files in {}", dir.display());
    paths
}

fn expected(path: &Path) -> Vec<String> {
    fs::read_to_string(path.with_extension("expected"))
        .unwrap_or_else(|_| panic!("{} has no .expected file", path.display()))
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_owned)
        .collect()
}

fn compile_rules(rel: &str) -> Vec<CompiledMatch> {
    PolicyDocument::from_yaml(&read(&manifest_dir().join(rel)))
        .unwrap()
        .rule_sets[0]
        .rules
        .iter()
        .map(|r| CompiledMatch::compile(&r.match_).unwrap())
        .collect()
}

fn eval_match(
    tree: &CompiledMatch,
    facts: &ObjectFacts,
    context: &EvaluationContext,
    action: ActionKind,
) -> bool {
    let variables = PathVariables::new();
    tree.eval(
        facts,
        &EvalContext {
            action,
            variables: &variables,
            context,
        },
    )
    .matches()
}

fn signer(publisher: &str, issuer: Option<&str>) -> SignerFact {
    SignerFact {
        status: SignerStatus::Valid,
        source: SignatureSource::Embedded,
        publisher: Some(publisher.to_owned()),
        issuer: issuer.map(str::to_owned),
        leaf_thumbprint_sha256: None,
        details: Default::default(),
    }
}

#[test]
fn examples_and_schema_header_validate() {
    let url = SCHEMA_HEADER
        .trim_end()
        .strip_prefix("# yaml-language-server: $schema=")
        .unwrap();
    assert!(
        url.ends_with(&format!("/schemas/policy/v{}.json", schema::CURRENT.major)),
        "{url}"
    );
    assert!(
        manifest_dir()
            .join("../../schemas/policy/v1.json")
            .is_file()
    );

    let schema = CompiledSchema::committed();
    for path in files(&manifest_dir().join("../../docs/examples/policies"), "yaml") {
        let text = read(&path);
        assert!(
            text.starts_with(SCHEMA_HEADER),
            "{} must start with the editor schema header",
            path.display()
        );
        let value = dsl::to_json_value(&text, &Limits::DEFAULT)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        if let Err(e) = schema.is_valid(&value) {
            panic!("{}: schema errors {e}", path.display());
        }
        let loaded = dsl::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let doc = loaded.document().clone();
        if let Err(errors) = loaded.validate() {
            panic!("{}: {errors:#?}", path.display());
        }
        assert_eq!(
            PolicyDocument::from_yaml(&dsl::to_string(&doc).unwrap()).unwrap(),
            doc,
            "{} does not round-trip",
            path.display()
        );
    }
    let yaml = read(&manifest_dir().join("../../docs/examples/policies/workstation-baseline.yaml"));
    let json = read(&manifest_dir().join("tests/fixtures/valid/workstation-baseline.json"));
    assert_eq!(
        PolicyDocument::from_yaml(&yaml).unwrap(),
        PolicyDocument::from_json(&json).unwrap()
    );
}

#[test]
fn json_and_yaml_fixtures_agree_and_report_locations() {
    let schema = CompiledSchema::committed();
    for dir in ["valid", "invalid", "malformed"] {
        for path in files(&manifest_dir().join("tests/fixtures").join(dir), "json") {
            let text = read(&path);
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            let as_yaml = dsl::to_json_value(&text, &Limits::DEFAULT)
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            assert_eq!(as_yaml, value, "{}", path.display());
            let (json_doc, yaml_doc) = (
                PolicyDocument::from_json(&text),
                PolicyDocument::from_yaml(&text),
            );
            assert_eq!(
                json_doc.is_ok(),
                yaml_doc.is_ok(),
                "{}: {:?} / {:?}",
                path.display(),
                json_doc.err(),
                yaml_doc.err()
            );
            let Ok(doc) = json_doc else { continue };
            assert_eq!(yaml_doc.unwrap(), doc);
            let written = dsl::to_string(&doc).unwrap();
            assert_eq!(PolicyDocument::from_yaml(&written).unwrap(), doc);
            let written_value = dsl::to_json_value(&written, &Limits::DEFAULT).unwrap();
            assert_eq!(
                schema.is_valid(&written_value).is_ok(),
                schema.is_valid(&value).is_ok(),
                "{}",
                path.display()
            );
        }
    }
    for path in files(&manifest_dir().join("tests/fixtures/yaml/invalid"), "yaml") {
        let loaded =
            dsl::from_str(&read(&path)).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let Err(errors) = loaded.validate() else {
            panic!("{} validated", path.display())
        };
        let found: Vec<_> = errors
            .iter()
            .map(|l| {
                format!(
                    "{} {} {}:{}",
                    l.error.code, l.error.path, l.location.line, l.location.column
                )
            })
            .collect();
        assert_eq!(found, expected(&path), "{}", path.display());
    }
    for path in files(&manifest_dir().join("tests/fixtures/yaml/rejected"), "yaml") {
        let Err(e) = dsl::from_str(&read(&path)) else {
            panic!("{} loaded", path.display())
        };
        let loc = e.location().unwrap();
        let mut found = format!("{} {}:{}", e.kind(), loc.line, loc.column);
        if let Some(pointer) = e.pointer() {
            found.push(' ');
            found.push_str(pointer);
        }
        assert_eq!(vec![found], expected(&path), "{}: {e}", path.display());
    }
}

#[test]
fn finance_and_context_examples_narrow_rules() {
    let rules = compile_rules("../../docs/examples/policies/finance-workstations.yaml");
    let (app, console) = (&rules[0], &rules[1]);
    let binary = |file: &str| {
        ObjectFacts::new()
            .with(Field::MetaProductName, "Example Ledger")
            .with(Field::MetaProductVersion, "12.1.0.0")
            .with(Field::MetaOriginalFilename, file)
            .with_signers(vec![signer(
                "Example Accounting Pty Ltd",
                Some("Example Issuing CA"),
            )])
    };
    let (ledger, admin_console) = (binary("Ledger.exe"), binary("LedgerAdmin.exe"));
    for (admin, remote) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut ctx = EvaluationContext::new();
        ctx.user.groups = Some(if admin {
            vec!["S-1-5-32-544".into(), "S-1-5-32-545".into()]
        } else {
            vec!["S-1-5-32-545".into()]
        });
        ctx.session.is_remote = Some(remote);
        assert!(eval_match(app, &ledger, &ctx, ActionKind::Allow));
        assert!(!eval_match(app, &admin_console, &ctx, ActionKind::Allow));
        assert!(!eval_match(console, &ledger, &ctx, ActionKind::Allow));
        assert_eq!(
            eval_match(console, &admin_console, &ctx, ActionKind::Allow),
            admin && !remote,
            "admin {admin}, remote {remote}"
        );
    }

    let rules = compile_rules("../../docs/examples/policies/context-criteria.yaml");
    let (support, helper, scripts) = (&rules[0], &rules[1], &rules[2]);
    let tool = ObjectFacts::new().with_signers(vec![signer("Example Remote Tools Ltd", None)]);
    let mut office = EvaluationContext::new();
    office.network.locations = Some(vec!["corporate".into()]);
    office.time.weekday = Some(Weekday::Wed);
    office.time.minute_of_day = Some(10 * 60);
    office.time.date = Date::new(2026, 11, 25);
    office.user.dn = Some("CN=bob,OU=Tier 1,OU=IT Support,DC=corp,DC=example,DC=org".into());
    assert!(eval_match(support, &tool, &office, ActionKind::Allow));
    for edit in [
        (|c| c.time.weekday = Some(Weekday::Sat)) as fn(&mut EvaluationContext),
        |c| c.time.minute_of_day = Some(18 * 60),
        |c| c.network.locations = Some(vec!["remote".into()]),
        |c| c.time = Default::default(),
        |c| c.user.dn = Some("CN=carol,OU=Finance,DC=corp,DC=example,DC=org".into()),
    ] {
        let mut c = office.clone();
        edit(&mut c);
        assert!(!eval_match(support, &tool, &c, ActionKind::Allow));
    }

    let binary = ObjectFacts::new().with(
        Field::HashSha256,
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    );
    let mut build = EvaluationContext::new();
    build.device.os_build = Some(22631);
    build.user.integrity_level = Some(IntegrityLevel::High);
    build.device.tags = Some(vec!["build".into(), "env.prod".into(), "x".into()]);
    assert!(eval_match(helper, &binary, &build, ActionKind::Allow));
    for edit in [
        (|c| c.user.integrity_level = Some(IntegrityLevel::Low)) as fn(&mut EvaluationContext),
        |c| c.device.os_build = Some(19045),
        |c| c.device.tags = Some(vec!["build".into()]),
    ] {
        let mut c = build.clone();
        edit(&mut c);
        assert!(!eval_match(helper, &binary, &c, ActionKind::Allow));
    }

    let script = ObjectFacts::new().with_path(PathFact::new(
        r"C:\Users\bob\Downloads\run.ps1",
        &VolumeMap::new(),
    ));
    let mut remote = EvaluationContext::new();
    remote.session.is_remote = Some(true);
    remote.session.client_ip = Some("203.0.113.9".parse().unwrap());
    assert!(eval_match(scripts, &script, &remote, ActionKind::Deny));
    remote.session.client_ip = Some("10.1.2.3".parse().unwrap());
    assert!(!eval_match(scripts, &script, &remote, ActionKind::Deny));
}
