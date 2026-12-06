//! Tests for criterion matching (#31, #32).

use std::time::{Duration, Instant};

use palisade_core::path::VolumeMap;
use proptest::prelude::*;

use super::{
    CompileErrorKind, CompiledCriterion, EvalContext, Note, REGEX_SIZE_LIMIT, Tri, Version,
    canonical_guid, fold,
};
use crate::context::EvaluationContext;
use crate::facts::{
    MediaMount, ObjectFacts, PathFact, PathVariable, PathVariables, SignatureSource, SignerFact,
    SignerStatus,
};
use crate::model::{ActionKind, Criterion, Field, FieldClass, Operator, Strength};
use crate::unknown::VolumeKind;

use Field::*;
use Operator::*;
use Tri::{Match, NoMatch, Unknown};

static NO_CONTEXT: EvaluationContext = EvaluationContext::EMPTY;
const SHA: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

fn crit(field: Field, operator: Operator, values: &[&str]) -> Criterion {
    Criterion::new(field, operator, values.iter().copied())
}

fn compile(field: Field, operator: Operator, values: &[&str]) -> CompiledCriterion {
    CompiledCriterion::compile(&crit(field, operator, values))
        .unwrap_or_else(|e| panic!("{field:?} {operator:?} {values:?}: {e:?}"))
}

fn compile_with(
    field: Field,
    operator: Operator,
    values: &[&str],
    f: impl FnOnce(&mut Criterion),
) -> CompiledCriterion {
    let mut c = crit(field, operator, values);
    f(&mut c);
    CompiledCriterion::compile(&c).unwrap()
}

fn compile_err(field: Field, operator: Operator, values: &[&str]) -> CompileErrorKind {
    match CompiledCriterion::compile(&crit(field, operator, values)) {
        Ok(_) => panic!("{field:?} {operator:?} {values:?} compiled"),
        Err(mut e) => e.remove(0).kind,
    }
}

fn assert_invalid(field: Field, operator: Operator, value: &str) {
    assert!(
        matches!(
            compile_err(field, operator, &[value]),
            CompileErrorKind::InvalidValue(_)
        ),
        "{field:?} {operator:?} {value:?}"
    );
}

fn eval_ctx(action: ActionKind, variables: &PathVariables) -> EvalContext<'_> {
    EvalContext {
        action,
        variables,
        context: &NO_CONTEXT,
    }
}
fn deny_ctx(variables: &PathVariables) -> EvalContext<'_> {
    eval_ctx(ActionKind::Deny, variables)
}
fn eval(c: &CompiledCriterion, facts: &ObjectFacts) -> Tri {
    c.eval(facts, &deny_ctx(&PathVariables::new())).result
}
fn text_facts(field: Field, value: &str) -> ObjectFacts {
    ObjectFacts::new().with(field, value)
}

fn at_path(raw: &str) -> ObjectFacts {
    ObjectFacts::new().with_path(
        PathFact::new(raw, &VolumeMap::new())
            .with_user_writable(false)
            .with_volume(VolumeKind::Fixed),
    )
}

fn ep(f: Field, op: Operator, val: &str, path: &str) -> Tri {
    eval(&compile(f, op, &[val]), &at_path(path))
}
fn et(f: Field, op: Operator, val: &str, text: &str) -> Tri {
    eval(&compile(f, op, &[val]), &text_facts(f, text))
}

fn eval_note(c: &CompiledCriterion, facts: &ObjectFacts, want: Tri, note: Note) {
    let e = c.eval(facts, &deny_ctx(&PathVariables::new()));
    assert_eq!(e.result, want);
    assert!(e.notes.contains(note), "expected {note:?} in {:?}", e.notes);
}

fn signer(status: SignerStatus, publisher: &str) -> SignerFact {
    SignerFact {
        status,
        source: SignatureSource::Embedded,
        publisher: Some(publisher.to_owned()),
        issuer: Some("Example Issuing CA".to_owned()),
        leaf_thumbprint_sha256: Some(SHA.to_owned()),
        details: Default::default(),
    }
}
fn signed(signers: Vec<SignerFact>) -> ObjectFacts {
    ObjectFacts::new().with_signers(signers)
}

fn within_secs(secs: u64, f: impl FnOnce()) {
    #[expect(
        clippy::disallowed_methods,
        reason = "times the operation to check its performance bound"
    )]
    let start = Instant::now();
    f();
    assert!(
        start.elapsed() < Duration::from_secs(secs),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn kleene_logic_operators_and_negation() {
    for a in [NoMatch, Match, Unknown] {
        assert_eq!(a.not().not(), a);
        for b in [NoMatch, Match, Unknown] {
            assert_eq!(
                (a.and(b), a.or(b), a.and(b).not()),
                (b.and(a), b.or(a), a.not().or(b.not()))
            );
        }
    }
    assert_eq!(
        (
            Unknown.not(),
            Unknown.and(NoMatch),
            Unknown.and(Match),
            Unknown.or(Match),
            Unknown.or(NoMatch)
        ),
        (Unknown, NoMatch, Unknown, Match, Unknown)
    );

    let rows: &[(Field, Operator, &[&str], &str, &str)] = &[
        (
            MetaProductName,
            Equals,
            &["Other", "Editor"],
            "editor",
            "Editors",
        ),
        (
            MetaProductName,
            NotEquals,
            &["Other", "Editor"],
            "Editors",
            "EDITOR",
        ),
        (MetaProductName, StartsWith, &["x", "Ed"], "editor", "Red"),
        (
            MetaProductName,
            EndsWith,
            &["x", "tor"],
            "Editor",
            "Editors",
        ),
        (MetaProductName, Contains, &["x", "dit"], "EDITOR", "Edtor"),
        (
            MetaProductName,
            NotContains,
            &["x", "dit"],
            "Edtor",
            "editor",
        ),
        (
            MetaProductName,
            Wildcard,
            &["x", "E?it*"],
            "editor 2",
            "Edtor",
        ),
        (
            MetaProductName,
            NotWildcard,
            &["x", "E?it*"],
            "Edtor",
            "edit",
        ),
        (
            MetaProductName,
            Regex,
            &["x", "ed[a-z]+r"],
            "EDITOR",
            "editor 2",
        ),
        (
            MetaProductName,
            NotRegex,
            &["x", "ed[a-z]+r"],
            "editor 2",
            "EDITOR",
        ),
        (
            MetaFileVersion,
            Equals,
            &["1.0", "2.5"],
            "2.5.0.0",
            "2.5.0.1",
        ),
        (
            MetaFileVersion,
            NotEquals,
            &["1.0", "2.5"],
            "2.5.0.1",
            "2.5",
        ),
        (
            MetaFileVersion,
            VersionEq,
            &["1.0", "2.5"],
            "2.5.0.0",
            "2.5.0.1",
        ),
        (MetaFileVersion, VersionGt, &["2.5"], "2.5.0.1", "2.5"),
        (MetaFileVersion, VersionGe, &["2.5"], "2.5", "2.4.65535"),
        (MetaFileVersion, VersionLt, &["2.5"], "2.4.9", "2.5"),
        (MetaFileVersion, VersionLe, &["2.5"], "2.5", "2.5.0.1"),
        (
            MetaFileVersion,
            VersionBetween,
            &["2.0", "3.0"],
            "3.0",
            "3.0.0.1",
        ),
    ];
    for (field, op, values, hit, miss) in rows {
        let c = compile(*field, *op, values);
        assert_eq!(
            (
                eval(&c, &text_facts(*field, hit)),
                eval(&c, &text_facts(*field, miss))
            ),
            (Match, NoMatch),
            "{op:?}"
        );
        eval_note(&c, &ObjectFacts::new(), Unknown, Note::FactMissing);
    }

    let nc = compile(MetaProductName, NotContains, &["a", "b"]);
    for (v, want) in [("xyz", Match), ("xaz", NoMatch), ("xbz", NoMatch)] {
        assert_eq!(eval(&nc, &text_facts(MetaProductName, v)), want);
    }
    let ne = compile(MetaProductName, NotEquals, &["a", "b"]);
    assert_eq!(
        (
            eval(&ne, &text_facts(MetaProductName, "c")),
            eval(&ne, &text_facts(MetaProductName, "B"))
        ),
        (Match, NoMatch)
    );

    let vars = PathVariables::new();
    for op in [NotEquals, NotContains, NotWildcard, NotRegex] {
        for (field, val) in [
            (MetaProductName, "x"),
            (PathFull, "C:\\Tools"),
            (SignerPublisher, "x"),
            (PathExtension, "exe"),
        ] {
            let c = compile(
                field,
                op,
                &[if op == NotRegex && field == PathFull {
                    "C:.*"
                } else {
                    val
                }],
            );
            for action in [ActionKind::Allow, ActionKind::Deny, ActionKind::Audit] {
                assert_eq!(
                    c.eval(&ObjectFacts::new(), &eval_ctx(action, &vars)).result,
                    Unknown,
                    "{field:?} {op:?}"
                );
            }
        }
    }
    assert_eq!(
        eval(&compile(HashSha256, NotEquals, &[SHA]), &ObjectFacts::new()),
        Unknown
    );
}

#[test]
fn case_folding_sensitivity_unicode_and_ntfs_paths() {
    for (val, fact, want) in [
        ("Straße İnc", "STRASSE İNC", NoMatch),
        ("Straße İnc", "straße İnc", Match),
        ("file", "FILE", Match),
        ("file", "fıle", Match),
        ("file", "FİLE", NoMatch),
    ] {
        assert_eq!(et(MetaCompanyName, Equals, val, fact), want);
    }
    assert_eq!(fold("ǆ", false), "Ǆ");

    let eq = compile_with(MetaProductName, Equals, &["Editor"], |c| {
        c.case_sensitive = Some(true)
    });
    assert_eq!(
        (
            eval(&eq, &text_facts(MetaProductName, "Editor")),
            eval(&eq, &text_facts(MetaProductName, "editor"))
        ),
        (Match, NoMatch)
    );
    let re = compile_with(MetaProductName, Regex, &["edit.*"], |c| {
        c.case_sensitive = Some(true)
    });
    assert_eq!(
        (
            eval(&re, &text_facts(MetaProductName, "editor")),
            eval(&re, &text_facts(MetaProductName, "Editor"))
        ),
        (Match, NoMatch)
    );
    let p = compile_with(PathFull, Equals, &["C:\\Tools\\A.exe"], |c| {
        c.case_sensitive = Some(true)
    });
    assert_eq!(
        (
            eval(&p, &at_path("c:\\Tools\\A.exe")),
            eval(&p, &at_path("C:\\tools\\A.exe"))
        ),
        (Match, NoMatch)
    );

    let (composed, decomposed) = ("caf\u{e9}", "cafe\u{301}");
    for op in [Equals, Regex, Wildcard] {
        assert_eq!(
            (
                et(MetaProductName, op, decomposed, composed),
                et(MetaProductName, op, composed, &decomposed.to_uppercase())
            ),
            (Match, Match),
            "{op:?}"
        );
    }

    // Paths fold with NTFS upcase table, no NFC on fact (#399).
    for (field, op, val, path, want) in [
        (
            PathFull,
            Equals,
            "C:\\Caf\u{e9}\\a.exe",
            "c:\\CAF\u{c9}\\A.EXE",
            Match,
        ),
        (
            PathFull,
            Equals,
            "C:\\Caf\u{e9}\\a.exe",
            "c:\\CAFE\u{301}\\A.EXE",
            NoMatch,
        ),
        (
            PathFull,
            Equals,
            "C:\\Cafe\u{301}\\a.exe",
            "C:\\Caf\u{e9}\\a.exe",
            Match,
        ),
        (
            PathFull,
            Equals,
            "C:\\Cafe\u{301}\\a.exe",
            "C:\\Cafe\u{301}\\a.exe",
            NoMatch,
        ),
        (
            PathFull,
            Equals,
            "C:\\setup.exe",
            "C:\\\u{17f}etup.exe",
            NoMatch,
        ),
        (
            PathFull,
            Equals,
            "C:\\SETUP.EXE",
            "C:\\\u{17f}etup.exe",
            NoMatch,
        ),
        (
            PathFull,
            Equals,
            "C:\\dig.exe",
            "C:\\d\u{131}g.exe",
            NoMatch,
        ),
        (PathFull, Equals, "C:\\k.exe", "C:\\\u{212a}.exe", NoMatch),
        (
            PathFull,
            Equals,
            "C:\\\u{1f80}.exe",
            "C:\\\u{1f88}.EXE",
            Match,
        ),
        (
            PathFileName,
            Equals,
            "SETUP.EXE",
            "C:\\\u{17f}etup.exe",
            NoMatch,
        ),
        (PathFileName, Equals, "SETUP.EXE", "C:\\setup.exe", Match),
        (
            PathFileName,
            Equals,
            "\u{1f80}.exe",
            "C:\\\u{1f88}.EXE",
            Match,
        ),
        (PathExtension, Equals, "S", "C:\\a.\u{17f}", NoMatch),
        (
            PathFull,
            Wildcard,
            "C:\\*\\setup.exe",
            "C:\\x\\\u{17f}etup.exe",
            NoMatch,
        ),
        (
            PathFull,
            Wildcard,
            "C:\\*\\setup.exe",
            "C:\\x\\SETUP.exe",
            Match,
        ),
        (
            PathFull,
            EndsWith,
            "\\setup.exe",
            "C:\\x\\\u{17f}etup.exe",
            NoMatch,
        ),
        (
            PathFileName,
            Wildcard,
            "s*.exe",
            "C:\\\u{17f}x.exe",
            NoMatch,
        ),
    ] {
        assert_eq!(
            ep(field, op, val, path),
            want,
            "{field:?} {op:?} {val} / {path}"
        );
    }
    assert_eq!(et(MetaProductName, Equals, "setup", "\u{17f}etup"), Match);
}

#[test]
fn hashes_compatibility_versions_strength_and_stored_facts() {
    let upper = SHA.to_ascii_uppercase();
    let c = compile(HashSha256, Equals, &[&format!("0x{upper}")]);
    assert_eq!(
        (
            eval(&c, &text_facts(HashSha256, SHA)),
            eval(&c, &text_facts(HashSha256, &upper)),
            eval(&c, &text_facts(HashSha256, &SHA.replace('9', "8")))
        ),
        (Match, Match, NoMatch)
    );
    eval_note(
        &compile(HashSha256, NotEquals, &[SHA]),
        &text_facts(HashSha256, "abc"),
        Unknown,
        Note::FactMalformed,
    );
    for (field, len) in [
        (HashSha384, 96),
        (HashSha512, 128),
        (HashMd5, 32),
        (HashPageSha1, 40),
    ] {
        let ok = "a".repeat(len);
        assert_eq!(et(field, Equals, &ok, &ok), Match);
        assert_invalid(field, Equals, &"a".repeat(len - 1));
    }

    // Operator-field compatibility table.
    for field in Field::ALL.into_iter().filter(|f| !f.is_context()) {
        for op in [Equals, Contains, Wildcard, Regex, VersionGe, VersionBetween] {
            let expected = match field.class() {
                FieldClass::Hash { .. } | FieldClass::Digest | FieldClass::Guid => op == Equals,
                FieldClass::OidSet | FieldClass::Number | FieldClass::Bool => false,
                FieldClass::Version => matches!(op, Equals | VersionGe | VersionBetween),
                _ => !op.is_version(),
            };
            assert_eq!(op.applies_to(field.class()), expected, "{field:?} {op:?}");
        }
    }
    assert_eq!(
        (
            compile_err(HashSha256, Contains, &["ab"]),
            compile_err(PathFull, VersionGe, &["1.0"])
        ),
        (
            CompileErrorKind::OperatorFieldMismatch,
            CompileErrorKind::OperatorFieldMismatch
        )
    );
    assert_eq!(
        (
            compile_err(MetaFileVersion, VersionBetween, &["1.0"]),
            compile_err(MetaFileVersion, VersionGe, &["1.0", "2.0"])
        ),
        (CompileErrorKind::ValueCount, CompileErrorKind::ValueCount)
    );

    // Version parsing & symmetric comparison.
    assert_eq!(
        (
            Version::parse_strict("10"),
            Version::parse_strict("1.2.3.65535")
        ),
        (
            Some(Version([10, 0, 0, 0])),
            Some(Version([1, 2, 3, 65535]))
        )
    );
    for bad in [
        "",
        "1.",
        ".1",
        "1..2",
        "1.2.3.4.5",
        "65536",
        "1.0a",
        " 1.0",
        "1,0",
    ] {
        assert_eq!(Version::parse_strict(bad), None, "{bad:?}");
    }
    assert_eq!(
        Version::parse_fact("10.0.19041.1 (WinBuild.160101.0800)"),
        Some((Version([10, 0, 19041, 1]), true))
    );
    assert_eq!(
        Version::parse_fact("10, 0, 19041, 1"),
        Some((Version([10, 0, 19041, 1]), false))
    );
    assert_eq!(
        (
            Version::parse_fact("1.2.3.4.5"),
            Version::parse_fact("v1.0")
        ),
        (None, None)
    );

    let range = compile(MetaFileVersion, VersionBetween, &["2.0", "3.0"]);
    let vars = PathVariables::new();
    for action in [ActionKind::Allow, ActionKind::Deny] {
        let ctx = eval_ctx(action, &vars);
        for (fact, want) in [
            ("1.9.65535.65535", NoMatch),
            ("2.0", Match),
            ("2.5", Match),
            ("3.0.0.0", Match),
            ("3.0.0.1", NoMatch),
        ] {
            assert_eq!(
                range.eval(&text_facts(MetaFileVersion, fact), &ctx).result,
                want,
                "{action:?} {fact}"
            );
        }
    }
    assert!(matches!(
        compile_err(MetaFileVersion, VersionBetween, &["3.0", "2.0"]),
        CompileErrorKind::InvalidValue(_)
    ));
    for op in [VersionGe, VersionLt] {
        eval_note(
            &compile(MetaFileVersion, op, &["1.0"]),
            &text_facts(MetaFileVersion, "unknown"),
            Unknown,
            Note::VersionUnparseable,
        );
    }
    assert_eq!(et(MetaFileVersion, NotEquals, "1.0", "x"), Unknown);
    eval_note(
        &compile(MetaFileVersion, VersionGe, &["10.0"]),
        &text_facts(MetaFileVersion, "10.0.1 beta"),
        Match,
        Note::VersionSuffixStripped,
    );

    // Strength ratings & metadata demand.
    use Strength::{Medium, Strong, Weak};
    for (field, want) in [
        (HashSha256, Strong),
        (HashAuthenticodeSha256, Strong),
        (SignerLeafThumbprint, Strong),
        (SignerPublisher, Medium),
        (PathFull, Medium),
        (HashSha1, Weak),
        (HashMd5, Weak),
        (HashPageSha256, Weak),
        (PathFileName, Weak),
        (PathExtension, Weak),
        (MetaProductName, Weak),
        (MetaFileVersion, Weak),
    ] {
        assert_eq!(field.strength(), Some(want), "{field:?}");
    }
    for field in [
        MetaLegalCopyright,
        MetaLanguage,
        MetaFileNameFallback,
        MetaFileSize,
        MetaPeMachine,
        MetaPeSubsystem,
        MetaIsDotnet,
        MsiProductCode,
        MsiUpgradeCode,
        MsiProductName,
        MsiManufacturer,
        MsiProductVersion,
        MsiPackageCode,
    ] {
        assert_eq!(field.strength(), Some(Weak), "{field:?}");
        assert!(
            !field.is_context()
                && !field.is_signer()
                && crate::demand::FactSet::of_field(field) == crate::demand::FactSet::METADATA
        );
    }
    assert!(Strong > Medium && Medium > Weak);
    for field in Field::ALL.into_iter().filter(|f| f.is_weak_hash()) {
        assert_eq!(field.strength(), Some(Weak));
    }

    // Stored number, bool, GUID facts & map/variable invariants.
    let big = compile(MetaFileSize, Gt, &["9"]);
    assert_eq!(
        (
            eval(&big, &text_facts(MetaFileSize, "10")),
            eval(&big, &text_facts(MetaFileSize, "9")),
            eval(&big, &ObjectFacts::new())
        ),
        (Match, NoMatch, Unknown)
    );
    for odd in ["", "x", "-1", "1e3", "99999999999999999999999"] {
        assert_eq!(eval(&big, &text_facts(MetaFileSize, odd)), Unknown);
    }
    let dotnet = compile(MetaIsDotnet, IsTrue, &[]);
    for (v, want) in [("true", Match), ("false", NoMatch), ("TRUE", Unknown)] {
        assert_eq!(eval(&dotnet, &text_facts(MetaIsDotnet, v)), want);
    }
    let code = compile(
        MsiProductCode,
        NotEquals,
        &["{12345678-9abc-DEF0-1234-56789abcdef0}"],
    );
    for (v, want) in [
        ("12345678-9ABC-def0-1234-56789ABCDEF0", NoMatch),
        ("{00000000-0000-0000-0000-000000000000}", Match),
        ("not a guid", Unknown),
    ] {
        assert_eq!(eval(&code, &text_facts(MsiProductCode, v)), want);
    }
    let canon = Some("{12345678-9ABC-DEF0-1234-56789ABCDEF0}".to_owned());
    assert_eq!(
        (
            canonical_guid("{12345678-9abc-def0-1234-56789abcdef0}"),
            canonical_guid("12345678-9ABC-DEF0-1234-56789ABCDEF0")
        ),
        (canon.clone(), canon)
    );
    for bad in [
        "",
        "{}",
        "{12345678-9ABC-DEF0-1234-56789ABCDEF0",
        "12345678-9ABC-DEF0-1234-56789ABCDEF0}",
        "12345678-9ABC-DEF0-1234",
        "12345678-9ABC-DEF0-1234-56789ABCDEF0-0",
        "1234567-89ABC-DEF0-1234-56789ABCDEF0",
        "1234567G-9ABC-DEF0-1234-56789ABCDEF0",
        "123456789ABCDEF0123456789ABCDEF0",
        "{{12345678-9ABC-DEF0-1234-56789ABCDEF0}}",
    ] {
        assert_eq!(canonical_guid(bad), None, "{bad:?}");
    }

    let mut facts = ObjectFacts::new();
    assert!(
        !facts.set(PathFull, "C:\\x")
            && !facts.set(SignerPublisher, "x")
            && facts.set(MetaProductName, "x")
    );
    assert_eq!(
        (facts.get(PathFull), facts.get(MetaProductName)),
        (None, Some("x"))
    );
    assert_eq!(
        (
            PathVariable::from_name("tmp"),
            PathVariable::from_name("NOPE")
        ),
        (Some(PathVariable::Temp), None)
    );
    assert!(
        PathVariables::new()
            .with(PathVariable::Temp, &["relative"])
            .get(PathVariable::Temp)
            .is_empty()
    );
}

#[test]
fn path_spellings_are_one_object() {
    let c = compile(PathFull, Equals, &["C:\\Tools\\App\\run.exe"]);
    let mut volumes = VolumeMap::new();
    volumes.insert("\\Device\\HarddiskVolume3", 'C');
    for spelling in [
        "C:\\Tools\\App\\run.exe",
        "c:/tools/app/RUN.EXE",
        "C:\\Tools\\\\App\\.\\run.exe",
        "C:\\Tools\\Other\\..\\App\\run.exe",
        "\\\\?\\C:\\Tools\\App\\run.exe",
        "\\??\\C:\\Tools\\App\\run.exe",
        "\\Device\\HarddiskVolume3\\Tools\\App\\run.exe",
        "C:\\Tools\\App\\run.exe::$DATA",
        "C:\\Tools\\App::$INDEX_ALLOCATION\\run.exe",
    ] {
        let f = ObjectFacts::new().with_path(
            PathFact::new(spelling, &volumes)
                .with_user_writable(false)
                .with_volume(VolumeKind::Fixed),
        );
        assert_eq!(eval(&c, &f), Match, "{spelling}");
    }
    assert_eq!(
        (
            eval(&c, &at_path("C:\\Tools\\App\\run.exe.")),
            eval(&c, &at_path("C:\\Tools\\App\\run.exe "))
        ),
        (NoMatch, NoMatch)
    );
    eval_note(
        &c,
        &at_path("\\Device\\HarddiskVolume9\\Tools\\App\\run.exe"),
        Unknown,
        Note::PathUnresolved,
    );
}

#[test]
fn unc_and_mapped_drives_match_both_forms() {
    let unc = compile(PathFull, StartsWith, &["\\\\fs01\\apps"]);
    let mut fact = PathFact::new("Z:\\tool.exe", &VolumeMap::new())
        .with_user_writable(false)
        .with_volume(VolumeKind::Fixed);
    fact.alias = Some(palisade_core::path::normalize("\\\\fs01\\apps\\tool.exe"));
    let mapped = ObjectFacts::new().with_path(fact);
    assert_eq!(
        (
            eval(&unc, &mapped),
            eval(&compile(PathFull, StartsWith, &["Z:\\"]), &mapped)
        ),
        (Match, Match)
    );
    assert_eq!(
        (
            eval(&unc, &at_path("\\\\?\\UNC\\FS01\\Apps\\x.exe")),
            eval(&unc, &at_path("\\\\fs01\\appsx\\x.exe"))
        ),
        (Match, NoMatch)
    );
}

#[test]
fn alternate_data_streams_are_their_own_object() {
    let ads = at_path("C:\\x\\a.txt:payload");
    for (field, op, val, want) in [
        (PathFull, Equals, "C:\\x\\a.txt", NoMatch),
        (PathFull, Equals, "C:\\x\\a.txt:payload", Match),
        (PathFull, StartsWith, "C:\\x", NoMatch),
        (PathFull, EndsWith, "a.txt", NoMatch),
        (PathFull, EndsWith, ":payload", Match),
        (PathFull, Regex, "C:\\\\x\\\\.*", NoMatch),
        (PathDirectory, Equals, "C:\\x", Match),
        (PathFileName, Equals, "a.txt", Match),
        (PathExtension, Equals, "txt", Match),
    ] {
        assert_eq!(
            eval(&compile(field, op, &[val]), &ads),
            want,
            "{field:?} {op:?} {val}"
        );
    }
    let file = at_path("C:\\Tools\\app.exe");
    for (op, val) in [(Wildcard, "**:**"), (Wildcard, "*:**"), (Contains, "e:p")] {
        assert_eq!(eval(&compile(PathFull, op, &[val]), &file), NoMatch);
    }
    let mid = compile(PathFull, Contains, &[":\\Program Files\\App\\"]);
    assert_eq!(
        (
            eval(&mid, &at_path("C:\\Program Files\\App\\readme.txt:payload")),
            eval(&mid, &at_path("C:\\Program Files\\App\\a.exe"))
        ),
        (NoMatch, Match)
    );
}

#[test]
fn short_names_that_were_not_expanded_are_unknown() {
    let mut short = PathFact::new("C:\\PROGRA~1\\a.exe", &VolumeMap::new())
        .with_user_writable(false)
        .with_volume(VolumeKind::Fixed);
    short.short_name_unresolved = true;
    let short = ObjectFacts::new().with_path(short);
    eval_note(
        &compile(PathFull, StartsWith, &["C:\\Program Files"]),
        &short,
        Unknown,
        Note::ShortNameUnresolved,
    );
    assert_eq!(
        eval(
            &compile(PathFull, NotWildcard, &["C:\\Program Files\\**"]),
            &short
        ),
        Unknown
    );
}

#[test]
fn paths_spellings_wildcards_streams_roots_and_short_names() {
    for (field, op, val, path, want) in [
        (PathFull, StartsWith, "C:\\Tools", "C:\\Tools\\a.exe", Match),
        (PathFull, StartsWith, "C:\\Tools", "C:\\Tools", Match),
        (
            PathFull,
            StartsWith,
            "C:\\Tools",
            "C:\\ToolsX\\a.exe",
            NoMatch,
        ),
        (PathFull, StartsWith, "C:\\", "C:\\a.exe", Match),
        (
            PathDirectory,
            Equals,
            "C:\\Tools",
            "C:\\Tools\\a.exe",
            Match,
        ),
        (
            PathDirectory,
            Equals,
            "C:\\Tools",
            "C:\\Tools\\sub\\a.exe",
            NoMatch,
        ),
        (PathDirectory, Equals, "C:\\", "C:\\a.exe", Match),
    ] {
        assert_eq!(ep(field, op, val, path), want);
    }

    // Path wildcards, consecutive `**`, and stream/plain separation.
    for (pat, path, want) in [
        ("C:\\Tools\\*.exe", "C:\\Tools\\a.exe", Match),
        ("C:\\Tools\\*.exe", "C:\\Tools\\sub\\a.exe", NoMatch),
        ("C:\\*", "C:\\", NoMatch),
        ("?:\\*", "C:\\", NoMatch),
        ("C:\\**\\*", "C:\\", NoMatch),
        ("C:\\**\\*", "C:\\a", Match),
        ("\\\\srv\\share\\*", "\\\\srv\\share", NoMatch),
        ("C:\\Tools\\*", "C:\\Tools", NoMatch),
        ("C:\\a*", "C:\\a", Match),
        ("C:\\Tools\\**", "C:\\Tools", Match),
        ("C:\\Tools\\**", "C:\\Tools\\a\\b\\c.exe", Match),
        ("C:\\Tools\\**", "C:\\ToolsX\\a.exe", NoMatch),
        ("C:\\Tools\\**\\run.exe", "C:\\Tools\\run.exe", Match),
        ("C:\\Tools\\**\\run.exe", "C:\\Tools\\a\\b\\run.exe", Match),
        ("C:\\Tools\\**\\run.exe", "C:\\Tools\\a\\xrun.exe", NoMatch),
        ("**\\cmd.exe", "C:\\Windows\\System32\\cmd.exe", Match),
        ("**\\cmd.exe", "C:\\Windows\\System32\\xcmd.exe", NoMatch),
        ("C:\\T?ols\\a.exe", "C:\\Tools\\a.exe", Match),
        ("C:\\T?ols\\a.exe", "C:\\Tols\\a.exe", NoMatch),
        ("C:\\a?b", "C:\\a\\b", NoMatch),
        ("C:\\a[*]b", "C:\\a*b", Match),
        ("C:\\a[*]b", "C:\\axb", NoMatch),
        ("C:\\a[?]", "C:\\a?", Match),
        ("C:/Tools/*.EXE", "c:\\tools\\A.exe", Match),
        ("C:\\x\\*", "C:\\x\\a.txt:payload", NoMatch),
        ("C:\\x\\*:*", "C:\\x\\a.txt:payload", Match),
        ("C:\\(a)+$\\*", "C:\\(a)+$\\b", Match),
        ("C:\\a\\**\\**\\b.exe", "C:\\a\\b.exe", Match),
        ("C:\\a\\**\\**\\b.exe", "C:\\a\\x\\y\\b.exe", Match),
        ("C:\\a\\**\\**", "C:\\a", Match),
        ("**\\**\\**\\cmd.exe", "C:\\cmd.exe", Match),
        ("**\\**\\cmd.exe", "C:\\xcmd.exe", NoMatch),
        ("?:\\", "C:\\", Match),
        ("?:\\Tools\\*.exe", "C:\\Tools\\app.exe", Match),
        ("?:\\Tools\\*.exe", "C:\\Tools\\a.exe:s", NoMatch),
        ("?:", "C:\\", NoMatch),
    ] {
        assert_eq!(ep(PathFull, Wildcard, pat, path), want, "{pat} on {path}");
    }
    for pat in ["a**z", "a*z"] {
        assert_eq!(et(MetaFileDescription, Wildcard, pat, "a\\b\\z"), Match);
    }

    // match_ads, file names/extensions, and bare roots.
    let (stream, plain_file) = (
        at_path(r"C:\Tools\a.exe:payload"),
        at_path(r"C:\Tools\a.exe"),
    );
    for (op, val) in [
        (Wildcard, r"C:\Tools\*"),
        (Equals, r"C:\Tools\a.exe"),
        (StartsWith, r"C:\Tools"),
        (Regex, r"C:\\Tools\\a\.exe"),
        (EndsWith, "a.exe"),
    ] {
        let with = compile_with(PathFull, op, &[val], |c| c.match_ads = Some(true));
        assert_eq!(
            (
                eval(&compile(PathFull, op, &[val]), &stream),
                eval(&with, &stream),
                eval(&with, &plain_file)
            ),
            (NoMatch, Match, Match),
            "{op:?}"
        );
    }
    assert_eq!(
        eval(
            &compile_with(PathFull, Equals, &[r"C:\Tools\a.exe:other"], |c| c
                .match_ads =
                Some(true)),
            &stream
        ),
        NoMatch
    );
    for (field, op) in [
        (PathFull, NotWildcard),
        (PathDirectory, Equals),
        (MetaProductName, Equals),
    ] {
        let mut c = crit(field, op, &[r"C:\Tools"]);
        c.match_ads = Some(true);
        assert!(matches!(
            CompiledCriterion::compile(&c).unwrap_err()[0].kind,
            CompileErrorKind::OptionNotApplicable("match_ads", _)
        ));
    }

    let ext = compile(PathExtension, Equals, &["exe", "ps1"]);
    assert_eq!(
        (
            eval(&ext, &at_path("C:\\a.PS1")),
            eval(&ext, &at_path("C:\\a.exe.txt")),
            eval(&ext, &at_path("C:\\noext"))
        ),
        (Match, NoMatch, NoMatch)
    );
    assert_eq!(
        (
            ep(PathExtension, NotEquals, "exe", "C:\\noext"),
            ep(
                PathFileName,
                Wildcard,
                "setup*.exe",
                "D:\\dl\\Setup-1.2.exe"
            )
        ),
        (Match, Match)
    );
    assert_invalid(PathExtension, Equals, ".exe");
    assert_invalid(PathFileName, Equals, "a\\b");

    for sr in ["C:\\:evil.ps1", "\\\\srv\\share\\:evil.ps1"] {
        for (field, op, val) in [
            (PathFileName, NotEquals, "cmd.exe"),
            (PathExtension, NotEquals, "ps1"),
            (PathDirectory, Equals, "C:\\"),
        ] {
            assert_eq!(ep(field, op, val, sr), Unknown);
        }
    }
    let root = at_path("C:\\");
    for (field, op, val) in [
        (PathFileName, NotEquals, "cmd.exe"),
        (PathExtension, NotEquals, "exe"),
        (PathDirectory, NotEquals, "C:\\Tools"),
    ] {
        eval_note(
            &compile(field, op, &[val]),
            &root,
            Unknown,
            Note::FactMissing,
        );
    }
}

#[test]
fn unknown_fold_paths_never_relax_a_rule() {
    let odd = |raw: &str| {
        ObjectFacts::new().with_path(
            PathFact::new(raw, &VolumeMap::new())
                .with_user_writable(false)
                .with_volume(VolumeKind::Fixed)
                .with_fold_unknown(),
        )
    };
    let vars = PathVariables::new();
    let (deny, audit, allow) = (
        eval_ctx(ActionKind::Deny, &vars),
        eval_ctx(ActionKind::Audit, &vars),
        eval_ctx(ActionKind::Allow, &vars),
    );
    let setup = compile(PathFull, Equals, &["\\\\srv\\share\\setup.exe"]);
    let (long_s, same, other) = (
        odd("\\\\srv\\share\\\u{17f}etup.exe"),
        odd("\\\\srv\\share\\SETUP.EXE"),
        odd("\\\\srv\\share\\other.exe"),
    );
    for ctx in [&deny, &audit] {
        for facts in [&long_s, &other] {
            let e = setup.eval(facts, ctx);
            assert!(e.result == Unknown && e.notes.contains(Note::FoldUnknown));
        }
        let e = setup.eval(&same, ctx);
        assert!(e.result == Match && !e.notes.contains(Note::FoldUnknown));
    }
    let e = setup.eval(&same, &allow);
    assert!(e.result == Unknown && e.notes.contains(Note::FoldUnknown));
    assert_eq!(setup.eval(&long_s, &allow).result, NoMatch);

    let not = compile(PathFull, NotEquals, &["\\\\srv\\share\\setup.exe"]);
    assert_eq!(
        (
            not.eval(&long_s, &deny).result,
            not.eval(&same, &deny).result
        ),
        (Match, Unknown)
    );
    assert_eq!(
        (
            setup.eval_under(&long_s, &deny, true).result,
            setup.eval_under(&same, &deny, true).result
        ),
        (NoMatch, Unknown)
    );
    assert_eq!(
        (
            setup.eval_under(&same, &allow, true).result,
            setup.eval_under(&long_s, &allow, true).result
        ),
        (Match, Unknown)
    );
    for (field, op, vals, want) in [
        (PathFileName, Equals, &["setup.exe"][..], Unknown),
        (PathExtension, Equals, &["dll"], Unknown),
        (PathDirectory, StartsWith, &["C:\\Tools"], Unknown),
        (PathIsAds, IsTrue, &[], NoMatch),
    ] {
        assert_eq!(compile(field, op, vals).eval(&long_s, &deny).result, want);
    }
    assert_eq!(
        setup
            .eval(
                &ObjectFacts::new().with_path(PathFact::new(
                    "\\\\srv\\share\\\u{17f}etup.exe",
                    &VolumeMap::new()
                )),
                &deny
            )
            .result,
        NoMatch
    );
}

#[test]
fn path_variables_streams_and_media_mounts() {
    let vars = PathVariables::new()
        .with(
            PathVariable::ProgramFiles,
            &["C:\\Program Files", "C:\\Program Files (x86)"],
        )
        .with(
            PathVariable::Temp,
            &["C:\\Users\\u1\\AppData\\Local\\Temp\\"],
        )
        .with(PathVariable::OsDrive, &["C:\\"]);
    let ctx = deny_ctx(&vars);
    for (op, val, path, want) in [
        (
            StartsWith,
            "%PROGRAMFILES%\\App",
            "C:\\Program Files (x86)\\App\\a.exe",
            Match,
        ),
        (
            StartsWith,
            "%programfiles%",
            "C:\\Program Files\\a.exe",
            Match,
        ),
        (
            StartsWith,
            "%PROGRAMFILES%\\App",
            "C:\\Program Files\\AppX\\a.exe",
            NoMatch,
        ),
        (
            Equals,
            "%TEMP%\\a.exe",
            "c:\\users\\U1\\appdata\\local\\temp\\A.EXE",
            Match,
        ),
        (
            Equals,
            "%TMP%\\a.exe",
            "C:\\Users\\u1\\AppData\\Local\\Temp\\a.exe",
            Match,
        ),
        (
            Wildcard,
            "%TEMP%\\**",
            "C:\\Users\\u1\\AppData\\Local\\Temp\\x\\y.exe",
            Match,
        ),
        (
            Wildcard,
            "%TEMP%\\**",
            "C:\\Users\\u1\\AppData\\Local\\TempX\\y.exe",
            NoMatch,
        ),
        (
            Wildcard,
            "%TEMP%\\*.exe",
            "C:\\Users\\u1\\AppData\\Local\\Temp\\y.exe",
            Match,
        ),
        (Equals, "%OSDRIVE%", "C:\\", Match),
        (StartsWith, "%OSDRIVE%\\Tools", "C:\\Tools\\a.exe", Match),
        (Wildcard, "%OSDRIVE%", "C:\\", Match),
        (Wildcard, "%OSDRIVE%", "C:\\a.exe", NoMatch),
        (Wildcard, "%OSDRIVE%\\*", "C:\\a.exe", Match),
        (Wildcard, "%OSDRIVE%\\**", "C:\\", Match),
        (Wildcard, "%OSDRIVE%\\**", "D:\\a.exe", NoMatch),
    ] {
        assert_eq!(
            compile(PathFull, op, &[val])
                .eval(&at_path(path), &ctx)
                .result,
            want,
            "{op:?} {val} {path}"
        );
    }
    let e = compile(PathFull, StartsWith, &["%APPDATA%"]).eval(&at_path("C:\\x.exe"), &ctx);
    assert!(e.result == Unknown && e.notes.contains(Note::UnknownVariable));

    for (field, op, bad) in [
        (PathFull, StartsWith, "%NOPE%\\x"),
        (PathFull, StartsWith, "%TEMP%x"),
        (PathFull, StartsWith, "%TEMP%\\..\\x"),
        (PathFull, StartsWith, "relative\\x"),
        (PathFull, StartsWith, "%TEMP%\\.\\x"),
        (PathFull, StartsWith, "%TEMP%\\..::$DATA\\x"),
        (PathFull, StartsWith, "%TEMP%\\.:$DATA"),
        (PathFull, Contains, "%TEMP%"),
        (PathFull, NotContains, "%TEMP%"),
        (PathFull, EndsWith, "%TEMP%"),
        (PathFull, Contains, "\\%TEMP%\\"),
        (PathFull, Contains, "\\%TEMP%\\a.exe"),
        (PathFull, Contains, "%NOTAVAR%\\%appdata%"),
        (PathFull, Contains, "50%%TEMP%"),
        (PathFull, Wildcard, "**\\%TEMP%\\*.exe"),
        (PathFull, StartsWith, "%OSDRIVE%\\%WINDIR%"),
        (PathFull, Equals, "C:\\%TEMP%\\a.exe"),
        (PathFileName, Wildcard, "a\\*"),
        (PathExtension, Wildcard, ".ex*"),
    ] {
        assert_invalid(field, op, bad);
    }
    compile(PathFull, Contains, &["%NOTAVAR%"]);
    compile(PathFull, Contains, &["100% done"]);
    assert!(
        PathVariables::new()
            .with(PathVariable::Temp, &["C:\\Temp:s"])
            .get(PathVariable::Temp)
            .is_empty()
    );

    assert_eq!(
        (
            ep(PathFull, Contains, "C:\\x", "C:\\x\\a.txt:s"),
            ep(PathFull, Contains, "C:\\x", "C:\\x\\a.txt")
        ),
        (NoMatch, Match)
    );
    assert_eq!(
        ep(PathFull, EndsWith, "a:payload", "C:\\dir\\a:payload"),
        Match
    );
    let tv = PathVariables::new().with(PathVariable::Temp, &["C:\\Temp"]);
    assert_eq!(
        compile(PathFull, Equals, &["%TEMP%\\::$INDEX_ALLOCATION"])
            .eval(&at_path("C:\\Temp"), &deny_ctx(&tv))
            .result,
        Match
    );

    assert_eq!(
        (
            PathVariable::from_name("removable"),
            PathVariable::from_name("HOT")
        ),
        (Some(PathVariable::Removable), Some(PathVariable::Hot))
    );
    let hot = compile(PathFull, StartsWith, &["%HOT%"]);
    let hv = PathVariables::new().with(PathVariable::Hot, &["E:\\", "F:\\"]);
    assert_eq!(
        (
            hot.eval(&at_path("F:\\setup.exe"), &deny_ctx(&hv)).result,
            hot.eval(&at_path("C:\\setup.exe"), &deny_ctx(&hv)).result,
            hot.eval(&at_path("F:\\setup.exe"), &deny_ctx(&PathVariables::new()))
                .result
        ),
        (Match, NoMatch, Unknown)
    );

    let rv = PathVariables::new().with(PathVariable::Removable, &[r"C:\Tools"]);
    let rctx = deny_ctx(&rv);
    let (yes, no) = (
        compile(PathFull, Equals, &[r"%REMOVABLE%\a.exe"]),
        compile(PathFull, NotEquals, &[r"%REMOVABLE%\a.exe"]),
    );
    for (root, removable, pos, neg) in [
        (Some(r"C:\Tools"), Some(true), Match, NoMatch),
        (Some(r"C:\"), Some(true), NoMatch, Match),
        (Some(r"C:\Tools"), Some(false), NoMatch, Match),
        (None, Some(false), Unknown, Unknown),
        (Some(r"C:\Tools"), None, Unknown, Unknown),
    ] {
        let mut path = PathFact::new(r"C:\Tools\a.exe", &VolumeMap::new());
        path.media_mount = Some(MediaMount {
            root: root.map(str::to_owned),
            removable,
            hot: None,
        });
        let f = ObjectFacts::new().with_path(path);
        assert_eq!(
            (yes.eval(&f, &rctx).result, no.eval(&f, &rctx).result),
            (pos, neg),
            "{root:?} {removable:?}"
        );
    }
}

#[test]
fn every_action_that_runs_trusts_or_excludes_only_trusts_safe_paths() {
    let dir = compile(PathDirectory, Equals, &["C:\\Tools"]);
    let vars = PathVariables::new();
    for action in ActionKind::ALL {
        let ctx = eval_ctx(action, &vars);
        for writable in [Some(true), None] {
            let mut fact = PathFact::new("C:\\Tools\\a.exe", &VolumeMap::new());
            fact.user_writable = writable;
            let e = dir.eval(&ObjectFacts::new().with_path(fact), &ctx);
            let want = if action.needs_identity() {
                (Unknown, true)
            } else {
                (Match, false)
            };
            assert_eq!(
                (e.result, e.notes.contains(Note::PathAclUnsafe)),
                want,
                "{action} {writable:?}"
            );
        }
        assert_eq!(
            dir.eval(&at_path("C:\\Tools\\a.exe"), &ctx).result,
            Match,
            "{action}"
        );
    }
}

#[test]
fn allow_rules_only_trust_paths_users_cannot_write() {
    let dir = compile(PathDirectory, Equals, &["C:\\Tools"]);
    let vars = PathVariables::new();
    let allow = eval_ctx(ActionKind::Allow, &vars);
    assert_eq!(
        dir.eval(
            &ObjectFacts::new().with_path(PathFact::new("C:\\Other\\a.exe", &VolumeMap::new())),
            &allow
        )
        .result,
        NoMatch
    );
    for vol in [
        None,
        Some(VolumeKind::Removable),
        Some(VolumeKind::Optical),
        Some(VolumeKind::Network),
    ] {
        let mut fact =
            PathFact::new("C:\\Tools\\a.exe", &VolumeMap::new()).with_user_writable(false);
        fact.volume = vol;
        assert!(!fact.acl_proven(), "{vol:?}");
        let f = ObjectFacts::new().with_path(fact);
        let e = dir.eval(&f, &allow);
        assert!(
            e.result == Unknown
                && e.notes.contains(Note::PathAclUnsafe)
                && dir.eval(&f, &deny_ctx(&vars)).result == Match
        );
    }
    let fixed = PathFact::new("C:\\Tools\\a.exe", &VolumeMap::new()).with_volume(VolumeKind::Fixed);
    assert!(
        !fixed.acl_proven()
            && fixed.clone().with_user_writable(false).acl_proven()
            && !fixed.with_user_writable(true).acl_proven()
    );
}

#[test]
fn path_location_facts() {
    let on = |raw: &str, volume: Option<VolumeKind>| {
        let mut p = PathFact::new(raw, &VolumeMap::new());
        p.volume = volume;
        p.drive_type = Some("removable".to_owned());
        p.bus = Some("usb".to_owned());
        p.user_can_change_acl = Some(false);
        ObjectFacts::new().with_path(p)
    };
    let (usb, share, stream, unk_vol) = (
        on("E:\\a.exe", Some(VolumeKind::Removable)),
        on("\\\\srv\\Tools\\a.exe", Some(VolumeKind::Network)),
        on("C:\\x\\a.txt:payload", Some(VolumeKind::Fixed)),
        on("C:\\a.exe", None),
    );
    let mut mapped = PathFact::new("Z:\\a.exe", &VolumeMap::new());
    mapped.alias = Some(palisade_core::path::normalize("\\\\srv\\share\\a.exe"));
    let mapped = ObjectFacts::new().with_path(mapped);
    for (field, op, vals, facts, want) in [
        (PathDriveType, Equals, &["REMOVABLE"][..], &usb, Match),
        (PathBus, Equals, &["usb"], &usb, Match),
        (PathBus, NotEquals, &["usb"], &usb, NoMatch),
        (PathIsUnc, IsTrue, &[], &share, Match),
        (PathIsUnc, IsFalse, &[], &usb, Match),
        (PathIsUnc, IsFalse, &[], &unk_vol, Unknown),
        (PathShare, Equals, &["\\\\SRV\\tools"], &share, Match),
        (PathShare, Equals, &["\\\\srv\\tools"], &usb, NoMatch),
        (PathShare, NotEquals, &["\\\\srv\\tools"], &usb, Match),
        (PathShare, NotEquals, &["\\\\x\\y"], &unk_vol, Unknown),
        (PathIsAds, IsTrue, &[], &stream, Match),
        (PathIsAds, IsTrue, &[], &usb, NoMatch),
        (PathUserCanChangeAcl, IsFalse, &[], &usb, Match),
        (PathIsUnc, IsTrue, &[], &mapped, Match),
        (PathShare, Equals, &["\\\\srv\\share"], &mapped, Match),
    ] {
        assert_eq!(
            eval(&compile(field, op, vals), facts),
            want,
            "{field:?} {op:?}"
        );
    }
    let mut bare = PathFact::new("C:\\a.exe", &VolumeMap::new());
    bare.drive_type = Some("unknown".to_owned());
    let bare = ObjectFacts::new().with_path(bare);
    for (field, op, vals) in [
        (PathDriveType, NotEquals, &["fixed"][..]),
        (PathBus, NotEquals, &["usb"][..]),
        (PathUserCanChangeAcl, IsFalse, &[][..]),
    ] {
        assert_eq!(
            (
                eval(&compile(field, op, vals), &bare),
                eval(&compile(field, op, vals), &ObjectFacts::new())
            ),
            (Unknown, Unknown)
        );
    }
    assert!(!ObjectFacts::new().set(PathBus, "usb"));
    for field in Field::ALL.into_iter().filter(|f| f.is_path_location()) {
        assert_eq!(field.strength(), Some(Strength::Weak));
    }
}

#[test]
fn path_requested_fails_closed_and_evaluates_pre_resolution_path() {
    use crate::demand::FactSet;
    use crate::engine::cache::{KeySeed, object_key};
    use crate::unknown::VolumeKind;

    assert_eq!(PathRequested.strength(), Some(Strength::Weak));
    assert_eq!(FactSet::of_field(PathRequested), FactSet::PATH);
    assert!(!ObjectFacts::new().set(PathRequested, r"C:\Links\a.exe"));

    let eq = compile(PathRequested, Equals, &[r"C:\Links\a.exe"]);
    let ne = compile(PathRequested, NotEquals, &[r"C:\Other\a.exe"]);
    let contains = compile(PathRequested, Contains, &[r"C:\Links"]);
    let vars = PathVariables::new();
    let allow_ctx = EvalContext {
        action: ActionKind::Allow,
        variables: &vars,
        context: &EvaluationContext::new(),
    };
    let deny_ctx = EvalContext {
        action: ActionKind::Deny,
        variables: &vars,
        context: &EvaluationContext::new(),
    };

    // Absent PathFact -> Unknown (FactMissing).
    let ev_none = eq.eval(&ObjectFacts::new(), &allow_ctx);
    assert_eq!(ev_none.result, Unknown);
    assert!(ev_none.notes.contains(Note::FactMissing));

    // Present PathFact with requested = None -> Unknown even if path.full matches!
    let base_fact = PathFact::new(r"C:\Links\a.exe", &VolumeMap::new())
        .with_volume(VolumeKind::Fixed)
        .with_user_writable(false);
    let without_req = ObjectFacts::new().with_path(base_fact.clone());
    assert_eq!(eq.eval(&without_req, &allow_ctx).result, Unknown);
    assert_eq!(eq.eval(&without_req, &deny_ctx).result, Unknown);
    assert_eq!(ne.eval(&without_req, &allow_ctx).result, Unknown);

    // Empty requested string -> Unknown (FactMissing).
    let empty_req = ObjectFacts::new().with_path(base_fact.clone().with_requested(""));
    assert_eq!(eq.eval(&empty_req, &deny_ctx).result, Unknown);

    // Unresolved requested path (e.g. unmapped NT device path) -> Unknown (PathUnresolved).
    let unresolved = ObjectFacts::new().with_path(
        base_fact
            .clone()
            .with_requested(r"\Device\HarddiskVolume9\Links\a.exe"),
    );
    let ev_unres = eq.eval(&unresolved, &deny_ctx);
    assert_eq!(ev_unres.result, Unknown);
    assert!(ev_unres.notes.contains(Note::PathUnresolved));

    // Present requested path differing from canonical path.full.
    let linked_safe = ObjectFacts::new().with_path(
        PathFact::new(r"C:\RealTarget\a.exe", &VolumeMap::new())
            .with_volume(VolumeKind::Fixed)
            .with_user_writable(false)
            .with_requested(r"C:\Links\a.exe"),
    );
    assert_eq!(eq.eval(&linked_safe, &allow_ctx).result, Match);
    assert_eq!(eq.eval(&linked_safe, &deny_ctx).result, Match);
    assert_eq!(contains.eval(&linked_safe, &deny_ctx).result, Match);
    assert_eq!(ne.eval(&linked_safe, &deny_ctx).result, Match);
    let eq_target = compile(PathRequested, Equals, &[r"C:\RealTarget\a.exe"]);
    assert_eq!(eq_target.eval(&linked_safe, &deny_ctx).result, NoMatch);

    // Allow rule fails closed when final path ACL is not proven safe.
    let linked_writable = ObjectFacts::new().with_path(
        PathFact::new(r"C:\Users\Alice\a.exe", &VolumeMap::new())
            .with_volume(VolumeKind::Fixed)
            .with_user_writable(true)
            .with_requested(r"C:\Links\a.exe"),
    );
    let ev_acl = eq.eval(&linked_writable, &allow_ctx);
    assert_eq!(ev_acl.result, Unknown);
    assert!(ev_acl.notes.contains(Note::PathAclUnsafe));
    assert_eq!(eq.eval(&linked_writable, &deny_ctx).result, Match);

    // Cache key distinguishes requested path values.
    let seed = KeySeed::new();
    let k1 = object_key(&without_req, &vars, &seed);
    let k2 = object_key(&linked_safe, &vars, &seed);
    let linked_other = ObjectFacts::new().with_path(
        PathFact::new(r"C:\RealTarget\a.exe", &VolumeMap::new())
            .with_volume(VolumeKind::Fixed)
            .with_user_writable(false)
            .with_requested(r"C:\Links\b.exe"),
    );
    let k3 = object_key(&linked_other, &vars, &seed);
    assert_ne!(k1, k2);
    assert_ne!(k2, k3);
}

#[test]
fn signer_criteria_only_trust_good_signatures() {
    let c = compile(SignerPublisher, Equals, &["Example Software Ltd"]);
    for (status, name) in [
        (SignerStatus::Valid, "Example Software Ltd"),
        (
            SignerStatus::ValidExpiredTimestamped,
            "example software ltd",
        ),
        (SignerStatus::CatalogSigned, "example software ltd"),
    ] {
        assert_eq!(
            eval(&c, &signed(vec![signer(status, name)])),
            Match,
            "{status:?}"
        );
    }
    for status in [
        SignerStatus::Revoked,
        SignerStatus::DigestMismatch,
        SignerStatus::Expired,
        SignerStatus::UntrustedRoot,
    ] {
        eval_note(
            &c,
            &signed(vec![signer(status, "Example Software Ltd")]),
            NoMatch,
            Note::SignerNotTrusted,
        );
    }
    assert_eq!(
        (eval(&c, &signed(vec![])), eval(&c, &ObjectFacts::new())),
        (NoMatch, Unknown)
    );
    let both = signed(vec![
        signer(SignerStatus::Revoked, "Example Software Ltd"),
        signer(SignerStatus::Valid, "Other Ltd"),
        signer(SignerStatus::CatalogSigned, "Example Software Ltd"),
    ]);
    assert_eq!(eval(&c, &both), Match);
    let valid_x = signed(vec![signer(SignerStatus::Valid, "x")]);
    assert_eq!(
        (
            eval(
                &compile(SignerIssuer, StartsWith, &["example issuing"]),
                &valid_x
            ),
            eval(
                &compile(SignerLeafThumbprint, Equals, &[&SHA.to_ascii_uppercase()]),
                &valid_x
            )
        ),
        (Match, Match)
    );
    let mut partial = signer(SignerStatus::Valid, "x");
    partial.publisher = None;
    assert_eq!(eval(&c, &signed(vec![partial])), Unknown);
}

#[test]
fn regex_semantics_limits_and_performance() {
    for pat in ["chkdsk(?! /f)", "(?=a)b", "(?<=a)b", "(?<!a)b"] {
        let kind = compile_err(MetaProductName, Regex, &[pat]);
        assert!(
            kind == CompileErrorKind::RegexLookAround && kind.to_string().contains("not_regex"),
            "{pat}"
        );
    }
    for pat in ["(a)\\1", "(a)(b)\\2"] {
        assert_eq!(
            compile_err(MetaProductName, Regex, &[pat]),
            CompileErrorKind::RegexBackreference
        );
    }
    for pat in [
        "a(",
        "a)|(?:b",
        "foo)|bar|(?:baz",
        "a)|.*|(?:b",
        ")",
        "(?:a",
    ] {
        assert!(
            matches!(
                compile_err(MetaProductName, Regex, &[pat]),
                CompileErrorKind::RegexSyntax(_)
            ),
            "{pat}"
        );
    }

    for (pat, text, want) in [
        ("dit", "editor", NoMatch),
        (".*dit.*", "editor", Match),
        ("a|b", "xa", NoMatch),
        ("a|b", "b", Match),
        ("(?-i)a|b", "xb", NoMatch),
        ("(?-i)a|b", "B", NoMatch),
        ("(?-i)a|b", "b", Match),
        ("(?m)a$", "a\nb", NoMatch),
    ] {
        assert_eq!(
            et(MetaProductName, Regex, pat, text),
            want,
            "{pat} / {text}"
        );
    }
    assert_eq!(
        ep(
            PathFull,
            Regex,
            "c:\\\\tools\\\\[a-z]+\\.exe",
            "C:\\TOOLS\\RUN.EXE"
        ),
        Match
    );

    let facts = text_facts(MetaProductName, "Example Suite 12 (x64)");
    assert_eq!(
        eval(&compile(MetaProductName, Regex, &["Suite [0-9]+"]), &facts),
        NoMatch
    );
    assert_eq!(
        eval(
            &compile_with(MetaProductName, Regex, &["Suite [0-9]+"], |c| c.anchored =
                Some(false)),
            &facts
        ),
        Match
    );
    assert_eq!(
        eval(
            &compile_with(MetaProductName, Regex, &["Suite [0-9]+"], |c| c.anchored =
                Some(true)),
            &facts
        ),
        NoMatch
    );
    let nr = compile_with(MetaProductName, NotRegex, &["beta"], |c| {
        c.anchored = Some(false)
    });
    assert_eq!(
        (
            eval(&nr, &text_facts(MetaProductName, "App beta 2")),
            eval(&nr, &text_facts(MetaProductName, "App 2"))
        ),
        (NoMatch, Match)
    );
    let mut w = crit(MetaProductName, Wildcard, &["x*"]);
    w.anchored = Some(false);
    assert!(matches!(
        CompiledCriterion::compile(&w).unwrap_err()[0].kind,
        CompileErrorKind::OptionNotApplicable("anchored", _)
    ));
}

#[test]
fn oversized_patterns_are_rejected() {
    assert_eq!(
        (
            compile_err(MetaProductName, Regex, &["(((a{100}){100}){100})"]),
            REGEX_SIZE_LIMIT
        ),
        (CompileErrorKind::PatternTooLarge, 1 << 20)
    );
}

#[test]
fn pathological_patterns_match_in_linear_time() {
    let (re, wc, big) = (
        compile(MetaFileDescription, Regex, &["(a+)+b"]),
        compile(MetaFileDescription, Wildcard, &["*a*a*a*a*a*a*a*a*b"]),
        text_facts(MetaFileDescription, &"a".repeat(2048)),
    );
    within_secs(20, || {
        for _ in 0..100 {
            assert_eq!((eval(&re, &big), eval(&wc, &big)), (NoMatch, NoMatch));
        }
    });
    let many = "\\w".repeat(1000);
    within_secs(20, || {
        let r = CompiledCriterion::compile(&crit(MetaProductName, Regex, &[&many]));
        assert!(matches!(
            r.map(|_| ()).map_err(|mut e| e.remove(0).kind),
            Ok(()) | Err(CompileErrorKind::PatternTooLarge)
        ));
    });
}

#[test]
fn path_requested_operators_and_fail_closed_edges() {
    let mut f = ObjectFacts::new();
    let mut pf = PathFact::new(r"C:\Real\bin\app.exe", &VolumeMap::new())
        .with_requested(r"C:\Alias\tools\app.exe");
    pf.user_writable = Some(false);
    f.path = Some(pf);

    for (op, pat, want) in [
        (Equals, r"C:\Alias\tools\app.exe", Match),
        (NotEquals, r"C:\Real\bin\app.exe", Match),
        (StartsWith, r"C:\Alias\tools", Match),
        (EndsWith, r"tools\app.exe", Match),
        (Contains, r"\Alias\", Match),
        (Wildcard, r"C:\Alias\**\*.exe", Match),
        (Regex, r"^C:\\Alias\\tools\\app\.exe$", Match),
        (Equals, r"C:\Real\bin\app.exe", NoMatch),
    ] {
        assert_eq!(
            eval(&compile(PathRequested, op, &[pat]), &f),
            want,
            "{op:?}"
        );
    }

    // Empty requested string fails closed to Unknown.
    let mut empty_req = f.clone();
    empty_req.path.as_mut().unwrap().requested = Some(String::new());
    assert_eq!(
        eval(
            &compile(PathRequested, Equals, &[r"C:\Alias\tools\app.exe"]),
            &empty_req
        ),
        Unknown
    );

    // Unresolved canonical path fails closed on PathRequested.
    let mut unresolved = f.clone();
    unresolved.path.as_mut().unwrap().short_name_unresolved = true;
    assert_eq!(
        eval(
            &compile(PathRequested, Equals, &[r"C:\Alias\tools\app.exe"]),
            &unresolved
        ),
        Unknown
    );

    // Non-ACL-proven path fails closed for Allow actions, still evaluates for Deny actions.
    let mut unverified_acl = f.clone();
    unverified_acl.path.as_mut().unwrap().user_writable = None;
    let c = compile(PathRequested, Equals, &[r"C:\Alias\tools\app.exe"]);
    let vars = PathVariables::new();
    assert_eq!(
        c.eval(
            &unverified_acl,
            &EvalContext {
                action: ActionKind::Allow,
                variables: &vars,
                context: &NO_CONTEXT,
            }
        )
        .result,
        Unknown
    );
    assert_eq!(
        c.eval(
            &unverified_acl,
            &EvalContext {
                action: ActionKind::Deny,
                variables: &vars,
                context: &NO_CONTEXT,
            }
        )
        .result,
        Match
    );
}

// --- Properties ----------------------------------------------------------

fn naive_wildcard(pattern: &[char], text: &[char]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some(('*', rest)) => (0..=text.len()).any(|i| naive_wildcard(rest, &text[i..])),
        Some(('?', rest)) => !text.is_empty() && naive_wildcard(rest, &text[1..]),
        Some((c, rest)) => text.first() == Some(c) && naive_wildcard(rest, &text[1..]),
    }
}

fn naive_path_glob(pattern: &[&str], text: &[&str]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((&"**", rest)) => (0..=text.len()).any(|i| naive_path_glob(rest, &text[i..])),
        Some((p, rest)) => {
            let p: Vec<char> = p.chars().collect();
            text.first()
                .is_some_and(|t| naive_wildcard(&p, &t.chars().collect::<Vec<_>>()))
                && naive_path_glob(rest, &text[1..])
        }
    }
}

proptest! {
    #[test]
    fn wildcard_agrees_with_a_naive_matcher(pattern in "[ab*?]{0,8}", text in "[ab]{0,10}") {
        let c = compile(MetaFileDescription, Wildcard, &[&pattern]);
        prop_assert_eq!(eval(&c, &text_facts(MetaFileDescription, &text)), Tri::from_bool(naive_wildcard(&pattern.chars().collect::<Vec<_>>(), &text.chars().collect::<Vec<_>>())));
    }

    #[test]
    fn path_star_never_crosses_a_component(a in "[a-z]{1,5}", b in "[a-z]{1,5}") {
        let c = compile(PathFull, Wildcard, &["C:\\*"]);
        prop_assert_eq!(eval(&c, &at_path(&format!("C:\\{a}"))), Match);
        prop_assert_eq!(eval(&c, &at_path(&format!("C:\\{a}\\{b}"))), NoMatch);
    }

    #[test]
    fn negation_is_the_kleene_complement(value in "[a-c]{1,3}", fact in proptest::option::of("[a-c]{0,4}")) {
        let facts = fact.as_deref().map_or_else(ObjectFacts::new, |f| text_facts(MetaProductName, f));
        for (pos, neg) in [(Equals, NotEquals), (Contains, NotContains), (Wildcard, NotWildcard), (Regex, NotRegex)] {
            prop_assert_eq!(eval(&compile(MetaProductName, neg, &[&value]), &facts), eval(&compile(MetaProductName, pos, &[&value]), &facts).not());
        }
    }

    #[test]
    fn hash_normalisation_is_idempotent(hex in "(0x|0X)?[0-9a-fA-F]{1,70}") {
        let once = super::normalize_hex(&hex).unwrap();
        prop_assert_eq!(super::normalize_hex(&once), Some(once.clone()));
        prop_assert!(!once.starts_with("0x") || hex.to_ascii_lowercase().starts_with("0x0x"));
        prop_assert_eq!(once.to_ascii_lowercase(), once);
    }

    #[test]
    fn compile_never_panics(
        field in proptest::sample::select(Field::ALL.to_vec()),
        operator in proptest::sample::select(Operator::ALL.to_vec()),
        values in proptest::collection::vec("\\PC{0,30}", 0..4),
        fact in "\\PC{0,40}",
    ) {
        let refs: Vec<&str> = values.iter().map(String::as_str).collect();
        if let Ok(c) = CompiledCriterion::compile(&crit(field, operator, &refs)) {
            let mut facts = ObjectFacts::new().with(field, fact.as_str());
            facts.path = Some(PathFact::new(&fact, &VolumeMap::new()));
            let _ = eval(&c, &facts);
            let mut context = NO_CONTEXT.clone();
            context.user.sid = Some(fact.clone());
            context.user.account_name = Some(fact.clone());
            context.user.groups = Some(vec![fact.clone()]);
            context.device.hostname = Some(fact.clone());
            context.device.tags = Some(vec![fact.clone()]);
            context.device.os_version = Some(fact.clone());
            let vars = PathVariables::new();
            let _ = c.eval(&facts, &EvalContext { action: ActionKind::Allow, variables: &vars, context: &context });
        }
    }

    #[test]
    fn path_wildcard_agrees_with_a_naive_matcher(
        rooted in any::<bool>(),
        pattern in proptest::collection::vec(proptest::sample::select(vec!["a", "b", "*", "?", "**", "a*", "*b", "?b"]), 1..5),
        text in proptest::collection::vec(proptest::sample::select(vec!["a", "b", "ab", "ba", "bb"]), 0..5),
    ) {
        if !rooted && text.is_empty() { return Ok(()); }
        let fact = format!("C:\\{}", text.join("\\"));
        let mut ps: Vec<&str> = if rooted { vec!["C:"] } else { Vec::new() };
        ps.extend(pattern.iter().copied());
        let mut ts = vec!["C:"];
        ts.extend(text.iter().copied());
        prop_assert_eq!(eval(&compile(PathFull, Wildcard, &[&ps.join("\\")]), &at_path(&fact)), Tri::from_bool(naive_path_glob(&ps, &ts)), "{} on {}", ps.join("\\"), fact);
    }
}
