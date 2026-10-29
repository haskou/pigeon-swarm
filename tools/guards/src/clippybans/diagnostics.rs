// SPDX-License-Identifier: AGPL-3.0-only
//! Reads `cargo clippy --message-format=json` for the ban list (PS-748).
//!
//! Two things matter, and `-D warnings` shows neither:
//! - a hit of `disallowed_methods` / `disallowed_types`, with the path the
//!   entry was written with (clippy prints the configured path, not the
//!   resolved one);
//! - a warning on `clippy.toml` itself. A path that "does not refer to a
//!   reachable function" is only a warning, so `clippy -D warnings` exits 0
//!   and the entry forbids nothing (spike G1, internal/spikes/G1-clippy-coverage.md
//!   section 1). Every such warning is returned so the caller can fail on it.
//!
//! The same source is checked by several compilation units (the library and
//! its test unit), so hits are deduplicated by position and path.

use super::list::{ExpectedUnreachable, FormatError, Lint, error};
use serde_json::Value;
use std::collections::BTreeSet;

/// One use of a banned path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    /// The workspace package whose code was linted.
    pub package: String,
    /// The compilation unit, `kind:name` (`lib:pigeon_net`, `build-script:build-script-build`).
    pub unit: String,
    /// The source file, as cargo prints it.
    pub file: String,
    /// 1-based line.
    pub line: usize,
    /// 1-based column.
    pub column: usize,
    /// Which list the entry is in.
    pub lint: Lint,
    /// The path as written in the entry.
    pub path: String,
}

/// A warning on a `clippy.toml` entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConfigWarning {
    /// The workspace package being linted.
    pub package: String,
    /// The compilation unit, `kind:name`.
    pub unit: String,
    /// The path the warning names, when it names one.
    pub path: Option<String>,
    /// The message as clippy printed it.
    pub message: String,
}

/// What a clippy run said.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Run {
    /// Every use of a banned path, deduplicated.
    pub hits: Vec<Hit>,
    /// Every diagnostic that points at a `clippy.toml`, deduplicated.
    pub config_warnings: Vec<ConfigWarning>,
}

impl ConfigWarning {
    /// Whether the warning says a path does not refer to a reachable item.
    #[must_use]
    pub fn is_unreachable_path(&self) -> bool {
        self.message.contains("does not refer to a reachable")
    }
}

/// The hits and configuration warnings in the JSON lines of `output`.
///
/// Lines that are not JSON objects are skipped (cargo prints progress on
/// stderr, and a test harness may mix output); a JSON line that is a
/// `compiler-message` with fields of the wrong type is an error.
///
/// # Errors
/// If a `compiler-message` lacks `package_id`, `target` or `message` in the
/// expected types.
pub fn read(output: &str) -> Result<Run, FormatError> {
    let mut hits = BTreeSet::new();
    let mut warnings = BTreeSet::new();
    for (index, raw_line) in output.lines().enumerate() {
        let Ok(value) = serde_json::from_str::<Value>(raw_line) else {
            continue;
        };
        if value.get("reason").and_then(Value::as_str) != Some("compiler-message") {
            continue;
        }
        let line = index + 1;
        let package = package_name(&value, line)?;
        let unit = unit_name(&value, line)?;
        let message = value
            .get("message")
            .ok_or_else(|| error(line, "a compiler-message without `message`"))?;
        let text = message.get("message").and_then(Value::as_str).unwrap_or("");
        let primary = primary_span(message);
        if let Some(path) = banned_path(text) {
            let (file, span_line, column) = primary
                .as_ref()
                .map(|span| (span.file.clone(), span.line, span.column))
                .ok_or_else(|| error(line, "a disallowed-* hit without a span"))?;
            hits.insert(Hit {
                package,
                unit,
                file,
                line: span_line,
                column,
                lint: if text.contains("disallowed method") {
                    Lint::Methods
                } else {
                    Lint::Types
                },
                path,
            });
        } else if primary
            .as_ref()
            .is_some_and(|span| span.file.ends_with("clippy.toml"))
        {
            warnings.insert(ConfigWarning {
                package,
                unit,
                path: first_quoted(text),
                message: text.to_owned(),
            });
        }
    }
    Ok(Run {
        hits: hits.into_iter().collect(),
        config_warnings: warnings.into_iter().collect(),
    })
}

struct Span {
    file: String,
    line: usize,
    column: usize,
}

fn primary_span(message: &Value) -> Option<Span> {
    let spans = message.get("spans")?.as_array()?;
    let span = spans
        .iter()
        .find(|span| span.get("is_primary").and_then(Value::as_bool) == Some(true))?;
    Some(Span {
        file: span.get("file_name")?.as_str()?.to_owned(),
        line: usize::try_from(span.get("line_start")?.as_u64()?).ok()?,
        column: usize::try_from(span.get("column_start")?.as_u64()?).ok()?,
    })
}

/// `use of a disallowed method `X`` / `... type `X``.
fn banned_path(message: &str) -> Option<String> {
    let rest = message
        .strip_prefix("use of a disallowed method ")
        .or_else(|| message.strip_prefix("use of a disallowed type "))?;
    first_quoted(rest)
}

fn first_quoted(text: &str) -> Option<String> {
    let start = text.find('`')? + 1;
    let length = text[start..].find('`')?;
    Some(text[start..start + length].to_owned())
}

fn package_name(value: &Value, line: usize) -> Result<String, FormatError> {
    let id = value
        .get("package_id")
        .and_then(Value::as_str)
        .ok_or_else(|| error(line, "a compiler-message without `package_id`"))?;
    // `path+file:///w/crates/node#pigeon-node@0.0.0` or `…/crates/node#0.0.0`
    // (the name is the last path segment then).
    let (location, fragment) = id
        .rsplit_once('#')
        .ok_or_else(|| error(line, format!("package id `{id}` has no `#`")))?;
    if let Some((name, _)) = fragment.split_once('@') {
        return Ok(name.to_owned());
    }
    location
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| error(line, format!("package id `{id}` names no package")))
}

fn unit_name(value: &Value, line: usize) -> Result<String, FormatError> {
    let target = value
        .get("target")
        .ok_or_else(|| error(line, "a compiler-message without `target`"))?;
    let name = target
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| error(line, "a target without `name`"))?;
    let kind = target
        .get("kind")
        .and_then(Value::as_array)
        .and_then(|kinds| kinds.first())
        .and_then(Value::as_str)
        .ok_or_else(|| error(line, "a target without `kind`"))?;
    Ok(format!("{kind}:{name}"))
}

/// What is wrong with the way `hits` cover `entries`, one line per problem:
/// an entry without a hit (no planted use, or the path forbids nothing), an
/// entry hit more than once, and a hit on a path that is not an entry.
///
/// `scope` selects the hits that count (one package of the fixture).
#[must_use]
pub fn coverage_problems<'a>(
    entries: impl IntoIterator<Item = &'a str>,
    hits: &[Hit],
    scope: impl Fn(&Hit) -> bool,
) -> Vec<String> {
    let entries: BTreeSet<&str> = entries.into_iter().collect();
    let mut problems = Vec::new();
    for entry in &entries {
        let found: Vec<&Hit> = hits
            .iter()
            .filter(|hit| scope(hit) && hit.path == *entry)
            .collect();
        match found.len() {
            1 => {}
            0 => problems.push(format!(
                "entry `{entry}` was not reported: no planted use, or the path forbids nothing"
            )),
            count => problems.push(format!(
                "entry `{entry}` was reported {count} times (expected once): {}",
                found
                    .iter()
                    .map(|hit| format!("{}:{}", hit.file, hit.line))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
    for hit in hits.iter().filter(|hit| scope(hit)) {
        if !entries.contains(hit.path.as_str()) {
            problems.push(format!(
                "`{}` at {}:{} was reported but is not an entry of the list",
                hit.path, hit.file, hit.line
            ));
        }
    }
    problems
}

/// The configuration warnings that are not an expected row: every
/// "does not refer to a reachable item" warning that has no
/// `(member, unit, path)` row in `expected`, and every other warning on a
/// `clippy.toml` (an unknown key, an unreadable file).
#[must_use]
pub fn unexpected_warnings(
    warnings: &[ConfigWarning],
    expected: &[ExpectedUnreachable],
) -> Vec<String> {
    warnings
        .iter()
        .filter(|warning| {
            !(warning.is_unreachable_path()
                && expected.iter().any(|row| {
                    Some(&row.path) == warning.path.as_ref()
                        && row.member == warning.package
                        && row.unit == warning.unit
                }))
        })
        .map(|warning| {
            format!(
                "{} ({}): {}",
                warning.package, warning.unit, warning.message
            )
        })
        .collect()
}

/// The rows of `expected` that no warning matched: a stale row hides a
/// future warning of the same shape.
#[must_use]
pub fn stale_rows(warnings: &[ConfigWarning], expected: &[ExpectedUnreachable]) -> Vec<String> {
    expected
        .iter()
        .filter(|row| {
            !warnings.iter().any(|warning| {
                warning.is_unreachable_path()
                    && Some(&row.path) == warning.path.as_ref()
                    && row.member == warning.package
                    && row.unit == warning.unit
            })
        })
        .map(|row| {
            format!(
                "[[unreachable]] row ({}, {}, {}) at clippy-bans.toml:{} matched no warning: remove it",
                row.member, row.unit, row.path, row.line
            )
        })
        .collect()
}

#[cfg(test)]
mod tests;
