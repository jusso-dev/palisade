//! `cargo xtask gen-fileid-fixtures`: the Windows OS-file identity corpus
//! (#331), checked against the OS's own tooling and against osquery.
//!
//! On a Windows machine (CI runs it on the hosted runners, as the
//! integration harness's `corpus-check` scenario), it:
//!
//! 1. picks 500+ OS files ([`select`]): System32 executables, DLLs and other
//!    PE kinds, the 32-bit system folders, kernel drivers, driver store
//!    files, language resource satellites (`.mui`), PowerShell scripts and
//!    modules, cached Windows Installer packages, packaged-app binaries and
//!    program files, spread evenly over each folder;
//! 2. exports the machine's trusted roots and runs the installed `pal fileid
//!    inspect` over every file once, with those roots as anchors and the
//!    OS catalog store (`System32\CatRoot`) as `--catroot`;
//! 3. asks the OS for its own answers (`os-reference.ps1`): `Get-FileHash`,
//!    `Get-AuthenticodeSignature`, `[System.Diagnostics.FileVersionInfo]`,
//!    `signtool verify /pa /a /all` when the SDK is installed, the Windows
//!    Installer `Property` table, and the code integrity policy cmdlets'
//!    Authenticode and page hashes;
//! 4. asks osquery (test-only, never shipped with or called by the agent,
//!    #370) for its `hash`, `file` and `authenticode` rows;
//! 5. compares every field ([`compare`]) and writes `summary.md` and
//!    `summary.json` to `--out`, prints both, and fails on any answer where
//!    palisade-fileid is more permissive than the OS, or any disagreement on
//!    a hash, version quad or installer code.
//!
//! The committed `testdata/os-corpus/windows-<arch>.json` is the summary of
//! an earlier run, for regression tracking: the run prints how its counts
//! moved, but does not fail on that, because the runner image changes.

pub mod compare;
mod golden;
pub mod select;

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use self::select::{Base, CATEGORIES, TARGET};

/// The fewest compared files a run accepts (#331).
pub const MIN_FILES: usize = 500;
/// The most catalog probes [`usable_catalogs`] makes.
const MAX_PROBES: usize = 2_000;
/// Paths per osquery statement.
const OSQUERY_CHUNK: usize = 100;
/// What `pal` prints when a catalog in `--catroot` does not load or verify.
const CATROOT_REJECTED: &str = "could not be loaded or verified";

/// The command's options.
#[derive(Debug)]
pub struct Options {
    /// The `pal.exe` to check.
    pub pal: Option<PathBuf>,
    /// Where the outputs go.
    pub out: PathBuf,
    /// `osqueryi.exe`.
    pub osquery: Option<PathBuf>,
    /// Fail without osquery.
    pub require_osquery: bool,
    /// Require a verified APPX row before updating the committed fixtures.
    pub require_verified_appx: bool,
}

/// The outcome: the report to print and whether it passed.
#[derive(Debug)]
pub struct Outcome {
    pub report: String,
    pub summary: Value,
    pub failures: Vec<String>,
}

fn windir() -> PathBuf {
    std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
}

fn program_files() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from)
}

/// The architecture name for the fixture file: `x64` or `arm64`.
fn arch() -> &'static str {
    match std::env::var("PROCESSOR_ARCHITECTURE").as_deref() {
        Ok("ARM64") => "arm64",
        _ => "x64",
    }
}

/// The committed summary for this architecture.
pub fn fixture_path(root: &Path) -> PathBuf {
    root.join("testdata/os-corpus")
        .join(format!("windows-{}.json", arch()))
}

/// Windows PowerShell 5.1 running `script`; see `vm::hosted` for why
/// `PSModulePath` is removed.
fn powershell(script: &Path) -> Command {
    let mut c = Command::new("powershell.exe");
    c.env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(script)
        .stdin(Stdio::null());
    c
}

fn output(mut c: Command, what: &str) -> Result<(bool, String, String), String> {
    let o = c.output().map_err(|e| format!("cannot run {what}: {e}"))?;
    Ok((
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    ))
}

/// Picks the corpus, as `(category, path)`.
fn pick() -> Vec<(&'static str, PathBuf)> {
    let candidates: Vec<(&'static str, Vec<PathBuf>, usize)> = CATEGORIES
        .iter()
        .map(|c| {
            let base = match c.base {
                Base::Windir => windir(),
                Base::ProgramFiles => program_files(),
            };
            let mut files = Vec::new();
            for d in c.dirs {
                let dir = if d.is_empty() {
                    base.clone()
                } else {
                    base.join(d)
                };
                files.extend(select::list(&dir, c.exts, c.depth).0);
            }
            files.sort();
            files.dedup();
            (c.name, files, c.quota)
        })
        .collect();
    select::plan(&candidates, TARGET)
}

/// Runs `pal fileid inspect` over the list; returns its records by
/// lower-case path, and its standard error.
fn run_pal(
    pal: &Path,
    list: &Path,
    catroot: &Path,
    anchors: &[String],
) -> Result<(BTreeMap<String, Value>, String), String> {
    let mut c = Command::new(pal);
    c.args([
        "fileid",
        "inspect",
        "--json",
        "--tiers",
        "t0,t1,t2,t3,t5",
        "--paths-from",
    ])
    .arg(list)
    .arg("--catroot")
    .arg(catroot)
    .args(anchors)
    .stdin(Stdio::null());
    // A record with errors makes pal exit 1, but is still a record.
    let (_, out, err) = output(c, "pal")?;
    let mut records = BTreeMap::new();
    for line in out.lines().filter(|l| !l.trim().is_empty()) {
        let v: Value = serde_json::from_str(line)
            .map_err(|e| format!("pal printed a line that is not JSON ({e}): {line}"))?;
        if let Some(p) = v.get("path").and_then(Value::as_str) {
            records.insert(p.to_lowercase(), v);
        }
    }
    Ok((records, err))
}

/// The `--anchor-dir` arguments for the exported roots. pal refuses to
/// start on a certificate it cannot parse, so those are removed from the
/// folder (and reported) one at a time.
fn usable_anchors(
    pal: &Path,
    probe: &Path,
    roots: &Path,
) -> Result<(Vec<String>, Vec<String>), String> {
    let args = vec!["--anchor-dir".to_owned(), roots.display().to_string()];
    let mut dropped = Vec::new();
    loop {
        let mut c = Command::new(pal);
        c.args(["fileid", "inspect", "--json", "--tiers", "t0"])
            .arg(probe)
            .args(&args)
            .stdin(Stdio::null());
        let (_, _, err) = output(c, "pal")?;
        let bad = std::fs::read_dir(roots)
            .map_err(|e| format!("cannot list {}: {e}", roots.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| err.contains(&format!("{} is not a certificate", p.display())));
        match bad {
            Some(p) => {
                std::fs::remove_file(&p)
                    .map_err(|e| format!("cannot remove {}: {e}", p.display()))?;
                dropped.push(p.display().to_string());
            }
            None if err.contains("--anchor-dir") => {
                return Err(format!("pal refused the exported roots: {err}"));
            }
            None => return Ok((args, dropped)),
        }
    }
}

/// Copies every catalog to `dir` once, so the probes can hard-link them
/// (the OS folder and the work folder may be on different volumes).
fn stage_catalogs(cats: &[PathBuf], dir: &Path) -> Result<Vec<PathBuf>, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    cats.iter()
        .enumerate()
        .map(|(i, c)| {
            let name = c
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            let to = dir.join(format!("{i:05}-{name}"));
            std::fs::copy(c, &to)
                .map(|_| to)
                .map_err(|e| format!("cannot copy {}: {e}", c.display()))
        })
        .collect()
}

/// Links (or copies) `cats` into a fresh `dir`.
fn link_catalogs(cats: &[PathBuf], dir: &Path) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    for c in cats {
        let to = dir.join(c.file_name().unwrap_or_default());
        if std::fs::hard_link(c, &to).is_err() {
            std::fs::copy(c, &to).map_err(|e| format!("cannot copy {}: {e}", c.display()))?;
        }
    }
    Ok(())
}

/// Whether `pal` accepts every catalog in `cats` as a `--catroot`, tried on
/// `probe`.
fn catalogs_load(
    pal: &Path,
    probe: &Path,
    cats: &[PathBuf],
    anchors: &[String],
    dir: &Path,
) -> Result<bool, String> {
    link_catalogs(cats, dir)?;
    let mut cmd = Command::new(pal);
    cmd.args(["fileid", "inspect", "--json", "--tiers", "t3"])
        .arg(probe)
        .arg("--catroot")
        .arg(dir)
        .args(anchors)
        .stdin(Stdio::null());
    let (_, _, err) = output(cmd, "pal")?;
    let _ = std::fs::remove_dir_all(dir);
    Ok(!err.contains(CATROOT_REJECTED))
}

/// Splits `cats` into the catalogs `pal` loads and verifies and the ones it
/// rejects, by halving the groups it rejects.
fn usable_catalogs(
    pal: &Path,
    probe: &Path,
    cats: &[PathBuf],
    anchors: &[String],
    work: &Path,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
    let mut good = Vec::new();
    let mut bad = Vec::new();
    let mut queue = vec![cats.to_vec()];
    let mut probes = 0;
    while let Some(group) = queue.pop() {
        if group.is_empty() {
            continue;
        }
        probes += 1;
        if probes > MAX_PROBES {
            return Err(format!(
                "more than {MAX_PROBES} probes to find the catalogs pal rejects; {} found so far",
                bad.len()
            ));
        }
        if catalogs_load(pal, probe, &group, anchors, &work.join("probe"))? {
            good.extend(group);
        } else if group.len() == 1 {
            bad.extend(group);
        } else {
            let (a, b) = group.split_at(group.len() / 2);
            queue.push(b.to_vec());
            queue.push(a.to_vec());
        }
    }
    good.sort();
    bad.sort();
    Ok((good, bad))
}

/// Every `.cat` under `dir`.
fn catalog_files(dir: &Path) -> Vec<PathBuf> {
    select::list(dir, &["cat"], 4).0
}

/// Required columns from the hash, file and authenticode tables.
fn missing_osquery_fields(row: Option<&Value>) -> impl Iterator<Item = &'static str> {
    ["md5", "sha1", "sha256", "size", "result"]
        .into_iter()
        .filter(move |field| {
            row.and_then(|r| r.get(*field))
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
        })
}

/// osquery's rows for `paths`, merged by lower-case path.
fn osquery(exe: &Path, paths: &[String]) -> Result<BTreeMap<String, Value>, String> {
    let mut rows = osquery_pass(exe, paths, false)?;
    // Retry any file missing a hash/file/authenticode answer once: freshly
    // extracted corpus files on Windows runners can briefly hit sharing locks
    // (for example antivirus scanning) during the first `hash` table pass.
    let missing: Vec<String> = paths
        .iter()
        .filter(|p| {
            missing_osquery_fields(rows.get(&p.to_lowercase()))
                .next()
                .is_some()
        })
        .cloned()
        .collect();
    if !missing.is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(500));
        for (key, row) in osquery_pass(exe, &missing, true)? {
            let entry = rows.entry(key).or_insert_with(|| json!({}));
            if let (Some(dest), Some(src)) = (entry.as_object_mut(), row.as_object()) {
                for (k, v) in src {
                    if v.as_str().is_some_and(|s| !s.is_empty()) || !dest.contains_key(k) {
                        dest.insert(k.clone(), v.clone());
                    }
                }
            }
        }
    }
    Ok(rows)
}

fn osquery_pass(
    exe: &Path,
    paths: &[String],
    retry: bool,
) -> Result<BTreeMap<String, Value>, String> {
    const TABLES: [(&str, &str); 3] = [
        ("hash", "path, md5, sha1, sha256"),
        (
            "file",
            "path, size, file_version, product_version, original_filename",
        ),
        (
            "authenticode",
            "path, result, subject_name, issuer_name, serial_number",
        ),
    ];
    let mut rows: BTreeMap<String, Value> = BTreeMap::new();
    for (table, columns) in TABLES {
        for chunk in paths.chunks(OSQUERY_CHUNK) {
            let list: Vec<String> = chunk
                .iter()
                .map(|p| format!("'{}'", p.replace('\'', "''")))
                .collect();
            let sql = format!(
                "SELECT {columns} FROM {table} WHERE path IN ({});\n",
                list.join(", ")
            );
            let mut child = Command::new(exe)
                .arg("--json")
                // Match select::MAX_SIZE (64 MiB); osquery's default --read_max
                // is 50 MiB, which leaves hash columns empty for 50-64 MiB files.
                .arg(format!("--read_max={}", select::MAX_SIZE))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("cannot run {}: {e}", exe.display()))?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(sql.as_bytes())
                    .map_err(|e| format!("cannot write to osquery: {e}"))?;
            }
            let o = child
                .wait_with_output()
                .map_err(|e| format!("osquery failed: {e}"))?;
            let diagnostic = String::from_utf8_lossy(&o.stderr);
            if !o.status.success() {
                return Err(format!("osquery {table} exited {}: {diagnostic}", o.status));
            }
            if retry && !diagnostic.trim().is_empty() {
                eprintln!("osquery {table} retry: {}", diagnostic.trim());
            }
            let text = String::from_utf8_lossy(&o.stdout);
            let start = text.find('[').ok_or_else(|| {
                format!(
                    "osquery printed no JSON for the {table} table: {}{}",
                    text,
                    String::from_utf8_lossy(&o.stderr)
                )
            })?;
            let parsed: Value = serde_json::from_str(text[start..].trim())
                .map_err(|e| format!("osquery's {table} rows are not JSON: {e}"))?;
            for row in parsed.as_array().into_iter().flatten() {
                let (Some(path), Some(obj)) =
                    (row.get("path").and_then(Value::as_str), row.as_object())
                else {
                    continue;
                };
                let entry = rows.entry(path.to_lowercase()).or_insert_with(|| json!({}));
                if let Some(e) = entry.as_object_mut() {
                    for (k, v) in obj {
                        e.insert(k.clone(), v.clone());
                    }
                }
            }
        }
    }
    Ok(rows)
}

fn osquery_version(exe: &Path) -> String {
    let mut c = Command::new(exe);
    c.arg("--version").stdin(Stdio::null());
    output(c, "osquery").map_or_else(
        |_| "unknown".to_owned(),
        |(_, out, err)| {
            format!("{out}{err}")
                .split_whitespace()
                .last()
                .unwrap_or("unknown")
                .to_owned()
        },
    )
}

/// Runs the whole check.
pub fn run(root: &Path, opts: &Options) -> Result<Outcome, String> {
    if !cfg!(windows) {
        return Err("gen-fileid-fixtures reads the OS's own files and tools; Windows only".into());
    }
    let pal = opts
        .pal
        .clone()
        .unwrap_or_else(|| root.join("target/release/pal.exe"));
    if !pal.is_file() {
        return Err(format!(
            "no pal at {} (give --pal or PALISADE_PAL)",
            pal.display()
        ));
    }
    let osquery_exe = match &opts.osquery {
        Some(p) if p.is_file() => Some(p.clone()),
        Some(p) => return Err(format!("no osquery at {}", p.display())),
        None if opts.require_osquery => {
            return Err("osquery is required (--osquery or PALISADE_OSQUERY)".into());
        }
        None => None,
    };
    let out = &opts.out;
    let work = out.join("work");
    std::fs::create_dir_all(&work).map_err(|e| format!("cannot create {}: {e}", work.display()))?;
    let script = root.join("xtask/src/os_corpus/os-reference.ps1");

    // 1. The corpus.
    let probe = windir().join("System32").join("notepad.exe");
    let mut picks = pick();
    if !picks
        .iter()
        .any(|(_, path)| path.as_os_str().eq_ignore_ascii_case(probe.as_os_str()))
    {
        picks.push(("system32-exe", probe.clone()));
    }
    let package = std::env::var_os("PALISADE_CORPUS_APPX").map(PathBuf::from);
    if let Some(path) = &package {
        picks.push(("store-package", path.clone()));
    }
    let list = out.join("corpus.txt");
    let text: String = picks
        .iter()
        .map(|(_, p)| format!("{}\n", p.display()))
        .collect();
    std::fs::write(&list, text).map_err(|e| format!("cannot write {}: {e}", list.display()))?;
    println!("os-corpus: {} files picked", picks.len());

    // 2. pal, trusting the OS's trusted roots.
    let roots = work.join("roots");
    let mut c = powershell(&script);
    c.args(["-Action", "anchors", "-Out"]).arg(&roots);
    let (ok, o, e) = output(c, "the OS reference script")?;
    if !ok {
        return Err(format!("exporting the trusted roots failed: {o}{e}"));
    }
    let (anchors, dropped_roots) = usable_anchors(&pal, &probe, &roots)?;
    let catroot = windir().join("System32").join("CatRoot");
    let (mut records, mut err) = run_pal(&pal, &list, &catroot, &anchors)?;
    let mut rejected_catalogs = Vec::new();
    if records.is_empty() && err.contains(CATROOT_REJECTED) {
        // pal refuses a catalog store it cannot fully verify, because "not
        // listed" would then prove nothing. Find the catalogs it rejects,
        // report them, and run again without them.
        println!("os-corpus: pal rejects part of the OS catalog store; finding which catalogs");
        let originals = catalog_files(&catroot);
        let staged = stage_catalogs(&originals, &work.join("catalogs"))?;
        let (good, bad) = usable_catalogs(&pal, &probe, &staged, &anchors, &work)?;
        let filtered = work.join("catroot");
        link_catalogs(&good, &filtered)?;
        // Report the OS's own paths.
        rejected_catalogs = bad
            .iter()
            .filter_map(|b| staged.iter().position(|s| s == b))
            .filter_map(|i| originals.get(i).cloned())
            .collect();
        (records, err) = run_pal(&pal, &list, &filtered, &anchors)?;
    }
    if records.is_empty() {
        return Err(format!("pal produced no records: {err}"));
    }

    // 3. The OS's answers.
    let reference = out.join("os-reference.jsonl");
    let mut c = powershell(&script);
    c.args(["-Action", "reference", "-List"])
        .arg(&list)
        .arg("-Out")
        .arg(&reference)
        .arg("-Work")
        .arg(&work);
    let (ok, o, e) = output(c, "the OS reference script")?;
    if !ok {
        return Err(format!("the OS reference script failed: {o}{e}"));
    }
    let mut ps: BTreeMap<String, Value> = BTreeMap::new();
    let mut meta = json!({});
    let ref_text = std::fs::read_to_string(&reference)
        .map_err(|e| format!("cannot read {}: {e}", reference.display()))?;
    for line in ref_text
        .lines()
        .map(|l| l.trim_start_matches('\u{feff}'))
        .filter(|l| !l.trim().is_empty())
    {
        let v: Value = serde_json::from_str(line)
            .map_err(|e| format!("the OS reference line is not JSON ({e}): {line}"))?;
        if v.get("meta").is_some() {
            meta = v;
        } else if let Some(p) = v.get("path").and_then(Value::as_str) {
            ps.insert(p.to_lowercase(), v);
        }
    }

    // 4. osquery.
    let paths: Vec<String> = picks.iter().map(|(_, p)| p.display().to_string()).collect();
    let (osq, osq_version) = match &osquery_exe {
        Some(exe) => (osquery(exe, &paths)?, Some(osquery_version(exe))),
        None => (BTreeMap::new(), None),
    };

    // 5. Compare.
    let mut tally = compare::Tally::default();
    let mut categories: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let (mut compared, mut pal_errors, mut os_errors) = (0, 0, 0);
    let mut unreadable = Vec::new();
    let mut failures = Vec::new();
    for (cat, p) in &picks {
        let path = p.display().to_string();
        let key = path.to_lowercase();
        let entry = categories.entry(cat).or_default();
        entry.0 += 1;
        let Some(fid) = records.get(&key).filter(|r| r.get("error").is_none()) else {
            pal_errors += 1;
            if unreadable.len() < 10 {
                let why = records
                    .get(&key)
                    .and_then(|r| r.get("error"))
                    .and_then(Value::as_str)
                    .unwrap_or("no record");
                unreadable.push(format!("{path}: {why}"));
            }
            continue;
        };
        let os = ps.get(&key).filter(|v| v.get("error").is_none());
        if let Some(row) = os {
            if let Err(reason) = golden::complete_reference(row, fid) {
                failures.push(format!("{path}: {reason}"));
            }
        } else {
            os_errors += 1;
        }
        if osquery_exe.is_some() {
            let missing = missing_osquery_fields(osq.get(&key)).collect::<Vec<_>>();
            if !missing.is_empty() {
                failures.push(format!(
                    "{path}: missing osquery columns: {}",
                    missing.join(", ")
                ));
            }
        }
        compare::file(&mut tally, &path, fid, os, osq.get(&key));
        compared += 1;
        entry.1 += 1;
    }

    let probe_key = probe.to_string_lossy().to_lowercase();
    if let Err(reason) = compare::notepad(records.get(&probe_key), ps.get(&probe_key), true) {
        failures.push(format!("{}: {reason}", probe.display()));
    }
    // Exercise the literal public diagnostic separately from the corpus run,
    // which supplies anchors and the verified catalog directory explicitly.
    let mut normal = Command::new(&pal);
    normal.args(["fileid", "inspect"]).arg(&probe).arg("--json");
    let (ok, stdout, stderr) = output(normal, "pal fileid inspect notepad")?;
    if !ok {
        failures.push(format!("plain editor inspection failed: {stderr}"));
    } else {
        let result = serde_json::from_str(&stdout).map_err(|e| format!("editor JSON: {e}"))?;
        if let Err(reason) = compare::notepad(Some(&result), ps.get(&probe_key), false) {
            failures.push(format!("plain editor inspection: {reason}"));
        }
    }
    if let Some(path) = package {
        let key = path.to_string_lossy().to_lowercase();
        if !compare::package_matches(records.get(&key), ps.get(&key)) {
            failures.push(format!(
                "{}: package family or verified signature differs from the OS",
                path.display()
            ));
        }
    }
    let golden = golden::collect(ps.iter().filter_map(|(path, os)| {
        records
            .get(path)
            .filter(|fid| fid.get("error").is_none())
            .map(|_| os)
    }));
    if opts.require_verified_appx && !golden.values().any(golden::verified_appx) {
        failures.push(
            "fixture updates require a verified APPX row with a package family name; set PALISADE_CORPUS_APPX to a signed .appx file".into(),
        );
    }
    let fixture = fixture_path(root).with_extension("jsonl");
    let known = match golden::check(&fixture, &golden) {
        Ok(n) => n,
        Err(e) => {
            failures.push(e);
            0
        }
    };
    if golden.len() < MIN_FILES {
        failures.push(format!(
            "only {} distinct OS file digests; the corpus needs {MIN_FILES}",
            golden.len()
        ));
    }
    std::fs::write(out.join("expected.jsonl"), golden::encode(&golden))
        .map_err(|e| format!("cannot write the per-file reference fixture: {e}"))?;
    if tally.failures() > 0 {
        failures.push(format!(
            "{} answers where palisade-fileid is more permissive than the OS, or disagrees on a gated field",
            tally.failures()
        ));
    }
    if pal_errors > 0 || os_errors > 0 {
        failures.push(format!(
            "missing per-file comparisons: {pal_errors} without a fileid record and {os_errors} without an OS reference"
        ));
    }

    let summary = json!({
        "schema": 1,
        "arch": arch(),
        "os_version": meta.get("os_version"),
        "os_product_type": meta.get("os_product_type"),
        "files": {
            "picked": picks.len(),
            "unique_os_files": golden.len(),
            "present_in_fixture": known,
            "compared": compared,
            "pal_errors": pal_errors,
            "os_reference_errors": os_errors,
            "osquery_rows": osq.len(),
        },
        "categories": categories.iter().map(|(k, (p, c))| ((*k).to_owned(), json!({"picked": p, "compared": c}))).collect::<serde_json::Map<_, _>>(),
        "sources": {
            "signtool": meta.get("signtool"),
            "ci_cmdlets_error": meta.get("ci_error"),
            "osquery": osq_version,
        },
        "catalogs_rejected_by_pal": rejected_catalogs.len(),
        "trusted_roots_dropped": dropped_roots.len(),
        "fields": tally.counts_json(),
        "signing_matrix": tally.signing_matrix,
        "failures": tally.failures(),
        "run_failures": failures,
    });

    let mut report = format!(
        "## OS-file identity corpus ({}, #331)\n\n{} files picked, {} compared, {} pal could not read, {} without an OS reference, osquery rows for {}.\n\n",
        arch(),
        picks.len(),
        compared,
        pal_errors,
        os_errors,
        osq.len()
    );
    if !rejected_catalogs.is_empty() {
        report.push_str(&format!(
            "pal rejected {} OS catalogs (left out of `--catroot`): {}\n\n",
            rejected_catalogs.len(),
            rejected_catalogs
                .iter()
                .take(20)
                .map(|c| c.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    for r in &dropped_roots {
        report.push_str(&format!(
            "- pal could not parse the trusted root {r}; left out\n"
        ));
    }
    for u in &unreadable {
        report.push_str(&format!("- pal: {u}\n"));
    }
    report.push('\n');
    report.push_str(&tally.report());
    report.push_str("\nSigning state, OS answer (Get-AuthenticodeSignature status and type) by palisade-fileid state:\n\n");
    for (os, by) in &tally.signing_matrix {
        report.push_str(&format!("- {os}: {by:?}\n"));
    }
    report.push_str(&fixture_drift(&fixture_path(root), &summary));
    if failures.is_empty() {
        report.push_str("\nResult: pass\n");
    } else {
        report.push_str(&format!("\nResult: FAIL\n- {}\n", failures.join("\n- ")));
    }

    let pretty = serde_json::to_string_pretty(&summary).unwrap_or_default();
    std::fs::write(out.join("summary.json"), format!("{pretty}\n"))
        .map_err(|e| format!("cannot write the summary: {e}"))?;
    std::fs::write(out.join("summary.md"), &report)
        .map_err(|e| format!("cannot write the summary: {e}"))?;
    Ok(Outcome {
        report,
        summary,
        failures,
    })
}

/// How the agreement counts moved since the committed summary.
fn fixture_drift(path: &Path, now: &Value) -> String {
    let Ok(text) = std::fs::read_to_string(path) else {
        return format!("\nNo committed summary at {} yet.\n", path.display());
    };
    let Ok(old) = serde_json::from_str::<Value>(&text) else {
        return format!("\n{} is not JSON.\n", path.display());
    };
    drift(&old, now)
}

/// The fields whose counts differ between two summaries.
fn drift(old: &Value, now: &Value) -> String {
    let mut out = String::from("\nChanges since the committed summary:\n\n");
    let mut any = false;
    let empty = serde_json::Map::new();
    let fields = |v: &Value| {
        v.get("fields")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    };
    let (a, b) = (fields(old), fields(now));
    let mut names: Vec<&String> = a.keys().chain(b.keys()).collect();
    names.sort();
    names.dedup();
    for name in names {
        let ka = a.get(name).and_then(Value::as_object).unwrap_or(&empty);
        let kb = b.get(name).and_then(Value::as_object).unwrap_or(&empty);
        let mut kinds: Vec<&String> = ka.keys().chain(kb.keys()).collect();
        kinds.sort();
        kinds.dedup();
        for kind in kinds {
            let x = ka.get(kind).and_then(Value::as_u64).unwrap_or(0);
            let y = kb.get(kind).and_then(Value::as_u64).unwrap_or(0);
            if x != y {
                any = true;
                out.push_str(&format!("- {name} / {kind}: {x} -> {y}\n"));
            }
        }
    }
    if !any {
        out.push_str("- none\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_and_signing_answer_still_requires_all_three_hashes() {
        let row = json!({"size": "42", "result": "trusted", "md5": "", "sha1": null});
        let missing: Vec<_> = missing_osquery_fields(Some(&row)).collect();
        assert_eq!(missing, ["md5", "sha1", "sha256"]);
    }

    #[test]
    fn drift_lists_changed_counts_only() {
        let old = json!({"fields": {"a": {"agree": 3, "mismatch": 1}, "gone": {"agree": 1}}});
        let now = json!({"fields": {"a": {"agree": 4, "mismatch": 1}, "new": {"agree": 2}}});
        let d = drift(&old, &now);
        assert!(d.contains("- a / agree: 3 -> 4"), "{d}");
        assert!(!d.contains("mismatch"), "{d}");
        assert!(d.contains("- gone / agree: 1 -> 0"), "{d}");
        assert!(d.contains("- new / agree: 0 -> 2"), "{d}");
        assert!(drift(&old, &old).contains("- none"));
    }

    #[test]
    fn it_refuses_to_run_off_windows() {
        if cfg!(windows) {
            return;
        }
        let opts = Options {
            pal: None,
            out: std::env::temp_dir(),
            osquery: None,
            require_osquery: false,
            require_verified_appx: false,
        };
        assert!(
            run(Path::new("."), &opts)
                .unwrap_err()
                .contains("Windows only")
        );
    }

    #[test]
    fn the_reference_script_and_fixture_folder_exist() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        assert!(root.join("xtask/src/os_corpus/os-reference.ps1").is_file());
        assert!(fixture_path(root).parent().unwrap().is_dir());
    }
}
