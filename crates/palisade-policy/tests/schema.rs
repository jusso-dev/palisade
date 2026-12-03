//! Committed JSON Schema and fixture policies checked against it (`PALISADE_BLESS=1` regenerates).

#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use palisade_policy::model::PolicyDocument;
use palisade_policy::schema;

const SCHEMA_PATH: &str = "../../schemas/policy/v1.json";

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

struct CompiledSchema {
    schemas: boon::Schemas,
    index: boon::SchemaIndex,
}

impl CompiledSchema {
    fn new() -> Self {
        let (mut schemas, mut compiler) = (boon::Schemas::new(), boon::Compiler::new());
        compiler.enable_format_assertions();
        compiler
            .add_resource(schema::SCHEMA_ID, schema::generate())
            .unwrap();
        let index = compiler.compile(schema::SCHEMA_ID, &mut schemas).unwrap();
        Self { schemas, index }
    }

    fn errors(&self, instance: &serde_json::Value) -> Vec<String> {
        let Err(e) = self.schemas.validate(instance, self.index) else {
            return Vec::new();
        };
        let (mut out, mut stack) = (Vec::new(), vec![&e]);
        while let Some(err) = stack.pop() {
            if let boon::ErrorKind::PropertyName { prop } = &err.kind {
                out.push(format!("propertyName:{prop}"));
            }
            out.push(err.instance_location.to_string());
            stack.extend(&err.causes);
        }
        out
    }
}

fn fixtures(dir: &str) -> Vec<PathBuf> {
    let mut paths: Vec<_> = fs::read_dir(manifest_dir().join("tests/fixtures").join(dir))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    assert!(!paths.is_empty(), "no fixtures in {dir}");
    paths
}

fn load(path: &Path) -> (String, serde_json::Value) {
    let text = fs::read_to_string(path).unwrap();
    let value = serde_json::from_str(&text).unwrap();
    (text, value)
}

fn expected(path: &Path) -> Vec<String> {
    fs::read_to_string(path.with_extension("expected"))
        .unwrap_or_else(|_| panic!("{} has no .expected file", path.display()))
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_owned)
        .collect()
}

#[test]
fn committed_schema_is_current_and_declares_metadata() {
    let path = manifest_dir().join(SCHEMA_PATH);
    let generated = schema::generate_pretty().unwrap();
    if std::env::var_os("PALISADE_BLESS").is_some() {
        fs::write(&path, &generated).unwrap();
    } else {
        let committed = fs::read_to_string(&path)
            .unwrap_or_default()
            .replace("\r\n", "\n");
        assert!(
            committed == generated,
            "{} is stale. Regenerate it with:\n  PALISADE_BLESS=1 cargo test -p palisade-policy --test schema",
            path.display()
        );
    }
    let value = schema::generate();
    assert_eq!(
        value["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(value["$id"], schema::SCHEMA_ID);
    assert_eq!(value["x-schema-version"], schema::CURRENT.to_string());
    assert!(schema::SCHEMA_ID.ends_with(&format!("/v{}.json", schema::CURRENT.major)));
}

#[test]
fn fixtures_match_schema_and_validation_expectations() {
    let schema = CompiledSchema::new();
    for path in fixtures("valid") {
        let (text, value) = load(&path);
        assert!(
            schema.errors(&value).is_empty(),
            "{}: schema errors {:?}",
            path.display(),
            schema.errors(&value)
        );
        let doc = PolicyDocument::from_json(&text).unwrap();
        assert_eq!(
            PolicyDocument::from_json(&doc.to_json_pretty().unwrap()).unwrap(),
            doc,
            "{} does not round-trip",
            path.display()
        );
        if let Err(errors) = doc.validate() {
            panic!("{}: {errors:#?}", path.display());
        }
    }
    for path in fixtures("invalid") {
        let (text, value) = load(&path);
        assert!(
            schema.errors(&value).is_empty(),
            "{}: schema errors {:?}",
            path.display(),
            schema.errors(&value)
        );
        let Err(errors) = PolicyDocument::from_json(&text).unwrap().validate() else {
            panic!("{} validated", path.display())
        };
        let found: Vec<_> = errors
            .iter()
            .map(|e| format!("{} {}", e.code, e.path))
            .collect();
        assert_eq!(found, expected(&path), "{}", path.display());
    }
    for path in fixtures("malformed") {
        let (text, value) = load(&path);
        let errors = schema.errors(&value);
        for location in expected(&path) {
            assert!(
                errors.contains(&location),
                "{}: no schema error at {location:?}; got {errors:?}",
                path.display()
            );
        }
        assert!(
            PolicyDocument::from_json(&text).map_or(true, |doc| doc.validate().is_err()),
            "{} was accepted",
            path.display()
        );
    }
}
