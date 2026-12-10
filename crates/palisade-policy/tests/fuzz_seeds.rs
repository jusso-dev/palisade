//! Seed inputs for palisade-policy fuzz targets (#25, #30, #32), run via `cargo xtask fuzz`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn seed_dir() -> PathBuf {
    let dir = PathBuf::from(
        std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR"),
    );
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn files(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let (mut out, mut stack) = (Vec::new(), vec![dir.to_path_buf()]);
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == ext) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn copy_all(dir: &Path, sources: &[PathBuf]) {
    assert!(!sources.is_empty(), "no seed sources");
    for (i, src) in sources.iter().enumerate() {
        fs::copy(src, dir.join(format!("seed-{i}"))).unwrap();
    }
}

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_policy_json_fuzz_seeds() {
    copy_all(
        &seed_dir(),
        &files(&manifest_dir().join("tests/fixtures"), "json"),
    );
}

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_policy_yaml_fuzz_seeds() {
    let mut sources = files(&manifest_dir().join("tests/fixtures/yaml"), "yaml");
    sources.extend(files(
        &manifest_dir().join("../../docs/examples/policies"),
        "yaml",
    ));
    copy_all(&seed_dir(), &sources);
}

const FIELDS: [&str; 3] = ["path.full", "meta.product_name", "path.file_name"];
const OPERATORS: [&str; 10] = [
    "wildcard",
    "not_wildcard",
    "regex",
    "not_regex",
    "equals",
    "not_equals",
    "starts_with",
    "ends_with",
    "contains",
    "not_contains",
];

fn selector(field: &str, operator: &str, case_sensitive: bool) -> u8 {
    let f = FIELDS.iter().position(|x| *x == field).unwrap();
    let o = OPERATORS.iter().position(|x| *x == operator).unwrap();
    let pick = u8::try_from(o * FIELDS.len() + f).unwrap();
    assert!(pick < 0x80);
    pick | if case_sensitive { 0x80 } else { 0 }
}

const PATTERNS: &[(&str, &str, bool, &str, &str, bool)] = &[
    (
        "path.full",
        "wildcard",
        false,
        r"C:\Program Files\**\*.exe",
        r"C:\Program Files\App\bin\app.exe",
        true,
    ),
    (
        "path.full",
        "wildcard",
        false,
        r"%PROGRAMFILES%\*\app?.exe",
        r"C:\Program Files\X\app1.exe",
        true,
    ),
    (
        "path.full",
        "wildcard",
        false,
        r"C:\x\*:*",
        r"C:\x\a.txt:payload",
        true,
    ),
    (
        "path.full",
        "wildcard",
        false,
        r"**\[*]odd[?].exe",
        r"D:\a\*odd?.exe",
        true,
    ),
    (
        "path.full",
        "not_wildcard",
        false,
        r"\\server\share\**",
        r"\\server\share\dir\f.exe",
        false,
    ),
    (
        "path.full",
        "regex",
        false,
        r"C:\\x\\.*",
        r"C:\x\a.txt:payload",
        false,
    ),
    (
        "path.full",
        "starts_with",
        false,
        r"C:\Tools",
        r"\Device\HarddiskVolume3\tools\a.exe",
        true,
    ),
    (
        "meta.product_name",
        "wildcard",
        false,
        "Ex*Suite ?",
        "Example Suite 2",
        true,
    ),
    (
        "meta.product_name",
        "regex",
        false,
        "Ex[a-z]+ (Suite|Tool)",
        "Example Tool",
        true,
    ),
    (
        "meta.product_name",
        "regex",
        false,
        "(a|aa)*b",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac",
        false,
    ),
    (
        "meta.product_name",
        "regex",
        false,
        r"\p{L}+\d{1,3}",
        "\u{dc}n\u{ef}code42",
        true,
    ),
    (
        "meta.product_name",
        "not_contains",
        false,
        "beta",
        "Example Suite",
        true,
    ),
    (
        "path.file_name",
        "starts_with",
        false,
        "notepad",
        "NOTEPAD.EXE",
        true,
    ),
    (
        "path.file_name",
        "ends_with",
        false,
        ".exe",
        "setup.EXE",
        true,
    ),
    (
        "path.file_name",
        "not_equals",
        false,
        "cmd.exe",
        "CMD.EXE",
        false,
    ),
    (
        "path.full",
        "wildcard",
        true,
        r"C:\Tools\*",
        r"c:\tools\a.exe",
        false,
    ),
    ("meta.product_name", "regex", true, "Ex.*", "example", false),
];

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_pattern_fuzz_seeds() {
    let dir = seed_dir();
    for (i, (field, op, case, pat, fact, _)) in PATTERNS.iter().enumerate() {
        let mut bytes = vec![selector(field, op, *case)];
        bytes.extend_from_slice(pat.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(fact.as_bytes());
        fs::write(dir.join(format!("seed-{i}")), bytes).unwrap();
    }
}

#[test]
fn pattern_seeds_compile_and_match_as_stated() {
    use palisade_core::path::VolumeMap;
    use palisade_policy::context::EvaluationContext;
    use palisade_policy::facts::{ObjectFacts, PathFact, PathVariable, PathVariables};
    use palisade_policy::model::{ActionKind, Criterion};
    use palisade_policy::ops::{CompiledCriterion, EvalContext, Tri};

    let (variables, context) = (
        PathVariables::new().with(PathVariable::ProgramFiles, &[r"C:\Program Files"]),
        EvaluationContext::new(),
    );
    let mut volumes = VolumeMap::new();
    volumes.insert(r"\Device\HarddiskVolume3", 'C');
    for (field, op, case, pat, fact, expected) in PATTERNS {
        let pick = usize::from(selector(field, op, *case) & 0x7f);
        assert_eq!(
            (
                FIELDS[pick % FIELDS.len()],
                OPERATORS[pick / FIELDS.len() % OPERATORS.len()]
            ),
            (*field, *op)
        );
        let criterion: Criterion = serde_json::from_value(serde_json::json!({
            "field": field, "operator": op, "values": [pat], "case_sensitive": case,
        }))
        .unwrap();
        let compiled = CompiledCriterion::compile(&criterion)
            .unwrap_or_else(|e| panic!("{field} {op} {pat:?}: {e:?}"));
        let facts = if field.starts_with("path.") {
            let raw = if *field == "path.file_name" {
                format!(r"C:\dir\{fact}")
            } else {
                (*fact).to_owned()
            };
            ObjectFacts::new().with_path(PathFact::new(&raw, &volumes))
        } else {
            ObjectFacts::new().with(criterion.field, *fact)
        };
        let result = compiled
            .eval(
                &facts,
                &EvalContext {
                    action: ActionKind::Deny,
                    variables: &variables,
                    context: &context,
                },
            )
            .result;
        assert_eq!(
            result,
            if *expected { Tri::Match } else { Tri::NoMatch },
            "{field} {op} {pat:?} on {fact:?}"
        );
    }
}

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_bundle_fuzz_seeds() {
    let (dir, sources) = (
        seed_dir(),
        files(&manifest_dir().join("tests/golden/bundles"), "cbor"),
    );
    assert!(!sources.is_empty(), "no golden bundles");
    for (i, src) in sources.iter().enumerate() {
        let bytes = fs::read(src).unwrap();
        fs::write(dir.join(format!("seed-{i}")), &bytes).unwrap();
        fs::write(
            dir.join(format!("seed-{i}-half")),
            &bytes[..bytes.len() / 2],
        )
        .unwrap();
    }
}

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_bundle_delta_fuzz_seeds() {
    use palisade_policy::bundle::{BundleDelta, BundleLimits, PolicyBundle, diff};
    let (dir, golden, limits) = (
        seed_dir(),
        manifest_dir().join("tests/golden/bundles"),
        BundleLimits::DEFAULT,
    );
    let read = |n: &str| PolicyBundle::decode(&fs::read(golden.join(n)).unwrap(), &limits).unwrap();
    let delta = diff(&read("minimal.cbor"), &read("baseline.cbor")).unwrap();
    let bytes = delta.to_bytes().unwrap();
    assert_eq!(BundleDelta::from_bytes(&bytes, &limits).unwrap(), delta);
    let mut trailing = bytes.clone();
    trailing.push(0);
    let mut bad_res = delta.clone();
    bad_res.result_bundle_hash = [0; 32];
    let mut bad_base = bad_res.clone();
    bad_base.base_bundle_hash = [0; 32];
    let (r_bytes, b_bytes) = (bad_res.to_bytes().unwrap(), bad_base.to_bytes().unwrap());
    for (name, data) in [
        ("seed-delta", bytes.as_slice()),
        ("seed-delta-half", &bytes[..bytes.len() / 2]),
        ("seed-delta-trailing", &trailing),
        ("seed-delta-result", &r_bytes),
        ("seed-delta-base", &b_bytes),
    ] {
        fs::write(dir.join(name), data).unwrap();
    }
}

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_hash_set_fuzz_seeds() {
    use palisade_policy::hashset::Digests;
    let dir = seed_dir();
    let set = |ns: &[u8]| Digests::from_digests(ns.iter().map(|n| [*n; 32]));
    let input = |b: &[u8], a: &[u8], r: &[u8]| {
        [
            vec![
                u8::try_from(b.len() / 32).unwrap(),
                u8::try_from(a.len() / 32).unwrap(),
            ],
            b.to_vec(),
            a.to_vec(),
            r.to_vec(),
        ]
        .concat()
    };
    let base = set(&[1, 3, 5]);
    for (name, bytes) in [
        (
            "applies",
            input(base.as_bytes(), set(&[2]).as_bytes(), set(&[3]).as_bytes()),
        ),
        (
            "remove-missing",
            input(base.as_bytes(), &[], set(&[4]).as_bytes()),
        ),
        (
            "add-present",
            input(base.as_bytes(), set(&[1]).as_bytes(), &[]),
        ),
        (
            "unsorted",
            input(
                &[set(&[5]).as_bytes(), set(&[1]).as_bytes()].concat(),
                &[],
                &[],
            ),
        ),
        ("short", input(&base.as_bytes()[..40], &[], &[])),
    ] {
        fs::write(dir.join(format!("seed-{name}")), bytes).unwrap();
    }
}

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_cmdline_fuzz_seeds() {
    let dir = seed_dir();
    let table: toml::Table =
        fs::read_to_string(manifest_dir().join("tests/vectors/ops/cmdline.toml"))
            .unwrap()
            .parse()
            .unwrap();
    let mut lines: Vec<String> = table["case"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c.get("context")?.get("process.command_line")?.as_str())
        .map(str::to_owned)
        .collect();
    lines.extend(
        [
            "",
            " ",
            "\"",
            "\"\"\"",
            r#"a "b\\\"c" "d""e""#,
            "a\t\tb  \\\\\\\"",
        ]
        .map(str::to_owned),
    );
    for (i, line) in lines.iter().enumerate() {
        fs::write(dir.join(format!("seed-{i}")), line).unwrap();
    }
}

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_vba_fuzz_seeds() {
    let dir = seed_dir();
    let seeds = [
        "Sub AutoOpen()\r\n  MsgBox \"hi\"\r\nEnd Sub",
        "Set o = CreateObject(Chr(87) & \"Script.\" _\r\n  & \"Shell\")",
        "x = Shell(\"cmd.exe /c dir\", vbHide)",
        "Private Declare PtrSafe Function F Lib \"k\" () As Long",
        "=EXEC(\"calc.exe\")",
        "x = \"a\"\"b\" & \"c\"",
        "ChrW$( 65 ) Chr(300) Chr(",
        "",
        " _",
    ];
    for (i, seed) in seeds.iter().enumerate() {
        fs::write(dir.join(format!("seed-{i}")), seed).unwrap();
    }
}
