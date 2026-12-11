//! Line-level unified diff for content versions (#183).
//!
//! [`unified`] compares two texts line by line with the Myers algorithm
//! (shortest edit script) and groups the edits into hunks with
//! [`CONTEXT`] lines of context, as `diff -u` does. Line endings are
//! ignored when comparing, so a file saved with CRLF instead of LF is not
//! all changed. The edit search is bounded by [`MAX_EDIT_DISTANCE`]; beyond
//! it the diff falls back to replacing the differing middle whole, which is
//! still correct, only less tidy.
//!
//! [`SyntaxHint`] tells the console how to highlight a file (INI, XML,
//! JSON, YAML), from its extension or, failing that, its first line.

use serde::Serialize;

/// Lines of context around each change.
pub const CONTEXT: usize = 3;

/// The largest edit distance the Myers search explores.
pub const MAX_EDIT_DISTANCE: usize = 4096;

/// How the console highlights a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyntaxHint {
    /// `key = value` with `[sections]`.
    Ini,
    /// XML.
    Xml,
    /// JSON.
    Json,
    /// YAML.
    Yaml,
    /// Plain text.
    Plain,
}

impl SyntaxHint {
    /// The hint for `path` with first line `first`.
    #[must_use]
    pub fn detect(path: &str, content: &str) -> Self {
        let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
        let ext = name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        match ext.as_str() {
            "ini" | "inf" | "cfg" | "conf" => return Self::Ini,
            "xml" | "config" | "manifest" | "xaml" | "csproj" => return Self::Xml,
            "json" => return Self::Json,
            "yaml" | "yml" => return Self::Yaml,
            _ => {}
        }
        let first = content.trim_start_matches('\u{feff}').trim_start();
        if first.starts_with("<?xml") || first.starts_with('<') {
            Self::Xml
        } else if first.starts_with('{') || first.starts_with('[') && first.contains('"') {
            Self::Json
        } else if first.starts_with("---") {
            Self::Yaml
        } else if first.starts_with('[') {
            Self::Ini
        } else {
            Self::Plain
        }
    }
}

/// One line of a hunk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "op", content = "text", rename_all = "snake_case")]
pub enum DiffLine {
    /// In both.
    Context(String),
    /// Only in the old text.
    Removed(String),
    /// Only in the new text.
    Added(String),
}

/// A hunk: a run of changes with context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Hunk {
    /// The first old line, 1-based (0 when the old range is empty).
    pub old_start: usize,
    /// The number of old lines.
    pub old_len: usize,
    /// The first new line, 1-based (0 when the new range is empty).
    pub new_start: usize,
    /// The number of new lines.
    pub new_len: usize,
    /// The lines.
    pub lines: Vec<DiffLine>,
}

/// A whole diff.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnifiedDiff {
    /// The old side's label.
    pub old_label: String,
    /// The new side's label.
    pub new_label: String,
    /// The highlighting hint.
    pub syntax: SyntaxHint,
    /// The hunks; empty when the texts are the same.
    pub hunks: Vec<Hunk>,
    /// Lines added.
    pub added: usize,
    /// Lines removed.
    pub removed: usize,
}

impl UnifiedDiff {
    /// The diff in `diff -u` text form.
    #[must_use]
    pub fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut out = format!("--- {}\n+++ {}\n", self.old_label, self.new_label);
        for h in &self.hunks {
            let _ = writeln!(
                out,
                "@@ -{},{} +{},{} @@",
                h.old_start, h.old_len, h.new_start, h.new_len
            );
            for l in &h.lines {
                let (sign, text) = match l {
                    DiffLine::Context(t) => (' ', t),
                    DiffLine::Removed(t) => ('-', t),
                    DiffLine::Added(t) => ('+', t),
                };
                out.push(sign);
                out.push_str(text);
                out.push('\n');
            }
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Keep,
    Del,
    Ins,
}

fn lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect()
}

/// The Myers shortest edit script from `a` to `b`, or `None` if it is
/// longer than `max_d`.
fn myers(a: &[&str], b: &[&str], max_d: usize) -> Option<Vec<Op>> {
    let (n, m) = (a.len(), b.len());
    let max = n + m;
    let limit = max.min(max_d);
    let offset = limit + 1;
    let mut v = vec![0_usize; 2 * offset + 1];
    let mut trace: Vec<Vec<usize>> = Vec::new();
    let mut found = None;
    'outer: for d in 0..=limit {
        trace.push(v.clone());
        let mut k = offset - d;
        while k <= offset + d {
            let down = k == offset - d || (k != offset + d && v[k - 1] < v[k + 1]);
            let mut x = if down { v[k + 1] } else { v[k - 1] + 1 };
            let mut y = (x + offset).checked_sub(k)?;
            while x < n && y < m && a[x] == b[y] {
                x += 1;
                y += 1;
            }
            v[k] = x;
            if x >= n && y >= m {
                found = Some(d);
                break 'outer;
            }
            k += 2;
        }
    }
    let d_end = found?;
    // Walk back through the trace.
    let mut ops = Vec::with_capacity(max);
    let (mut x, mut y) = (n, m);
    for d in (1..=d_end).rev() {
        let v = &trace[d];
        let k = x + offset - y;
        let down = k == offset - d || (k != offset + d && v[k - 1] < v[k + 1]);
        let prev_k = if down { k + 1 } else { k - 1 };
        let prev_x = v[prev_k];
        let prev_y = prev_x + offset - prev_k;
        while x > prev_x && y > prev_y {
            ops.push(Op::Keep);
            x -= 1;
            y -= 1;
        }
        ops.push(if down { Op::Ins } else { Op::Del });
        if down {
            y -= 1;
        } else {
            x -= 1;
        }
    }
    while x > 0 && y > 0 {
        ops.push(Op::Keep);
        x -= 1;
        y -= 1;
    }
    ops.reverse();
    Some(ops)
}

/// The edit script, trimmed of the common prefix and suffix first.
fn script(a: &[&str], b: &[&str]) -> Vec<Op> {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (am, bm) = (&a[prefix..a.len() - suffix], &b[prefix..b.len() - suffix]);
    let middle = myers(am, bm, MAX_EDIT_DISTANCE).unwrap_or_else(|| {
        let mut ops = vec![Op::Del; am.len()];
        ops.extend(std::iter::repeat_n(Op::Ins, bm.len()));
        ops
    });
    let mut ops = vec![Op::Keep; prefix];
    ops.extend(middle);
    ops.extend(std::iter::repeat_n(Op::Keep, suffix));
    ops
}

/// The line diff of `old` and `new`.
#[must_use]
pub fn unified(old_label: &str, old: &str, new_label: &str, new: &str, path: &str) -> UnifiedDiff {
    let (a, b) = (lines(old), lines(new));
    let ops = script(&a, &b);
    // Each op with its old and new line index.
    let mut rows = Vec::with_capacity(ops.len());
    let (mut i, mut j) = (0, 0);
    for op in ops {
        rows.push((op, i, j));
        match op {
            Op::Keep => {
                i += 1;
                j += 1;
            }
            Op::Del => i += 1,
            Op::Ins => j += 1,
        }
    }
    let changed: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| r.0 != Op::Keep)
        .map(|(n, _)| n)
        .collect();
    let mut hunks = Vec::new();
    let mut idx = 0;
    while idx < changed.len() {
        let start = changed[idx].saturating_sub(CONTEXT);
        let mut end = changed[idx];
        while idx + 1 < changed.len() && changed[idx + 1] <= end + 2 * CONTEXT + 1 {
            idx += 1;
            end = changed[idx];
        }
        let end = (end + CONTEXT + 1).min(rows.len());
        hunks.push(hunk(&rows[start..end], &a, &b));
        idx += 1;
    }
    UnifiedDiff {
        old_label: old_label.to_owned(),
        new_label: new_label.to_owned(),
        syntax: SyntaxHint::detect(path, if new.is_empty() { old } else { new }),
        added: rows.iter().filter(|r| r.0 == Op::Ins).count(),
        removed: rows.iter().filter(|r| r.0 == Op::Del).count(),
        hunks,
    }
}

fn hunk(rows: &[(Op, usize, usize)], a: &[&str], b: &[&str]) -> Hunk {
    let mut lines = Vec::with_capacity(rows.len());
    let (mut old_len, mut new_len) = (0, 0);
    for &(op, i, j) in rows {
        match op {
            Op::Keep => {
                lines.push(DiffLine::Context(a[i].to_owned()));
                old_len += 1;
                new_len += 1;
            }
            Op::Del => {
                lines.push(DiffLine::Removed(a[i].to_owned()));
                old_len += 1;
            }
            Op::Ins => {
                lines.push(DiffLine::Added(b[j].to_owned()));
                new_len += 1;
            }
        }
    }
    let (_, i0, j0) = rows[0];
    Hunk {
        old_start: if old_len == 0 { i0 } else { i0 + 1 },
        old_len,
        new_start: if new_len == 0 { j0 } else { j0 + 1 },
        new_len,
        lines,
    }
}
