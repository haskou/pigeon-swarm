// SPDX-License-Identifier: AGPL-3.0-only
//! The unsafe-leaf rule ([`Rule::UnsafeLeaf`], ADR 0004 section 11, PS-879): `unsafe_code`
//! stays `forbid` in every member but the Win32 leaf, and the leaf's own lints table and
//! `windows-sys` features are what the ADR names.
//!
//! The holder is the compiler: under `unsafe_code = "forbid"` `rustc` rejects an
//! `allow(unsafe_code)` anywhere in the crate (error E0453), including one behind
//! `cfg_attr` or in a macro. That holds only for a member that inherits the workspace
//! table, so this rule reads the one thing the compiler cannot: the manifests. It fails on
//!
//! - a root `[workspace.lints.rust]` whose `unsafe_code` is not `"forbid"`;
//! - a member other than the leaf without `[lints] workspace = true`, or with any other
//!   key under `lints` (a `[lints.rust]` table, a dotted or inline spelling, a
//!   `[workspace]` table with `lints`): the table would replace the inherited one;
//! - a leaf lints table that is not the workspace table with `unsafe_code` at `deny` and
//!   the entries of [`rules::WIN32_EXTRA_LINTS`] at `deny` added;
//! - a `windows-sys` dependency of the leaf with any feature list but
//!   [`rules::WIN32_SYS_FEATURES`], and a feature of the leaf that forwards to a
//!   `windows-sys` feature. (Default features and a rename are not judged: `windows-sys`
//!   0.61.2 has `default = []`, and a rename changes nothing about what is compiled.)
//!
//! The scan is textual, like [`crate::lintconfig`] (the guard carries no TOML parser) and
//! fails closed: a line it cannot read in a lints table is a finding, and so is a
//! multi-line string (`"""` or `'''`) anywhere in a manifest the rule reads. Text inside such
//! a string can look like a table header (`[lints]`, `workspace = true`) that Cargo reads
//! as plain text, so a member could fake its inheritance, the root its `forbid`, or the
//! leaf an entry its table lacks; a manifest that needs one must keep it out of these
//! files. The leaf table must
//! use the plain form `[lints.<tool>]` with `name = value` lines, which is how the root
//! table is written; a dotted or inline spelling there is a finding.
//!
//! The rule runs only when the workspace has the leaf as a member. The graph rules
//! ([`crate::rules::ALLOWED_EDGES`] with `require_all_members`) fail when the real
//! workspace lacks it, so dropping the leaf does not switch this rule off silently.

use crate::error::{Error, FileAction};
use crate::lintconfig::{ConfigHit, inline_entries, key_parts, without_comment};
use crate::metadata::{Member, array_field, dependency_kind, string_array_field, string_field};
use crate::report::{Report, Rule};
use crate::rules;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

/// The lints of a manifest as `(tool, lint) -> value`, the value with spaces removed and
/// single quotes turned into double quotes so two spellings of one value compare equal.
type LintTable = BTreeMap<(String, String), String>;

/// Where the lints tables sit in a manifest.
#[derive(Clone, Copy)]
pub(crate) enum Where {
    /// `[workspace.lints.<tool>]` of the root manifest.
    Workspace,
    /// `[lints.<tool>]` of a member.
    Member,
}

impl Where {
    fn prefix(self) -> &'static [&'static str] {
        match self {
            Where::Workspace => &["workspace", "lints"],
            Where::Member => &["lints"],
        }
    }
}

/// Runs the rule for the workspace at `workspace_root`.
///
/// # Errors
/// If the root manifest or a member manifest cannot be read, or a dependency entry of the
/// leaf is malformed.
pub(crate) fn check(
    workspace_root: &Path,
    members: &[Member<'_>],
    report: &mut Report,
) -> Result<(), Error> {
    let Some(leaf) = members.iter().find(|m| m.name == rules::WIN32_CRATE) else {
        return Ok(());
    };
    let root_text = read(&workspace_root.join("Cargo.toml"))?;
    let root = lint_table(&root_text, Where::Workspace);
    match &root {
        Ok(table) if forbids_unsafe(table) => {}
        Ok(_) => report.push(
            Rule::UnsafeLeaf,
            "(workspace)",
            "Cargo.toml: `[workspace.lints.rust]` does not set `unsafe_code = \"forbid\"`; every member but the Win32 leaf inherits it (ADR 0004 section 11)".into(),
        ),
        Err(hit) => push_hit(report, "(workspace)", "Cargo.toml", hit),
    }
    for member in members.iter().filter(|m| m.name != rules::WIN32_CRATE) {
        let text = read(&member.directory.join("Cargo.toml"))?;
        for hit in lints_override(&text) {
            push_hit(report, member.name, "Cargo.toml", &hit);
        }
    }
    let leaf_text = read(&leaf.directory.join("Cargo.toml"))?;
    if let Ok(root) = &root {
        check_leaf_table(&leaf_text, root, report);
    }
    check_windows_sys(leaf, report)
}

fn forbids_unsafe(table: &LintTable) -> bool {
    table.get(&("rust".to_owned(), "unsafe_code".to_owned())) == Some(&"\"forbid\"".to_owned())
}

fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::io(FileAction::Read, path, source))
}

fn push_hit(report: &mut Report, label: &str, file: &str, hit: &ConfigHit) {
    let place = if hit.line == 0 {
        file.to_owned()
    } else {
        format!("{file}:{}", hit.line)
    };
    report.push(
        Rule::UnsafeLeaf,
        label,
        format!(
            "{place}: {} (ADR 0004 section 11: only the Win32 leaf has a lints table of its own)",
            hit.detail
        ),
    );
}

fn concerns_lints(path: &[String]) -> bool {
    path.first().is_some_and(|first| first == "lints")
        || (path.first().is_some_and(|first| first == "workspace")
            && path.get(1).is_some_and(|second| second == "lints"))
}

/// Whether `path` is `prefix` or lies below it.
fn under(path: &[String], prefix: &[&str]) -> bool {
    path.len() >= prefix.len() && path.iter().zip(prefix).all(|(part, wanted)| part == wanted)
}

fn hit(line: usize, detail: String) -> ConfigHit {
    ConfigHit { line, detail }
}

const MULTILINE_STRING_MARKERS: [&str; 2] = ["\"\"\"", "'''"];

/// The first line of `manifest` that opens or closes a multi-line string, which the text scan
/// cannot tell from a real table.
fn multiline_string(manifest: &str) -> Option<ConfigHit> {
    manifest
        .lines()
        .position(|line| MULTILINE_STRING_MARKERS.iter().any(|marker| line.contains(marker)))
        .map(|index| {
            hit(
                index + 1,
                "a multi-line string (`\"\"\"` or `'''`) in a manifest this rule reads: its text could pass for a lints table, so write the value on one line".into(),
            )
        })
}

/// What in the manifest of a member (not the leaf) keeps it from inheriting the workspace
/// lints unchanged: empty when it holds `[lints] workspace = true` and nothing else under
/// `lints`.
pub(crate) fn lints_override(manifest: &str) -> Vec<ConfigHit> {
    if let Some(found) = multiline_string(manifest) {
        return vec![found];
    }
    let mut hits = Vec::new();
    let mut table: Vec<String> = Vec::new();
    let mut inherits = false;
    for (index, raw) in manifest.lines().enumerate() {
        let line_number = index + 1;
        let line = without_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            let header = header
                .trim_start_matches('[')
                .trim_end()
                .trim_end_matches(']');
            table = key_parts(header);
            if concerns_lints(&table) && table != ["lints"] {
                hits.push(hit(
                    line_number,
                    format!("`[{header}]` replaces the workspace lints"),
                ));
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            if concerns_lints(&table) {
                hits.push(hit(
                    line_number,
                    format!("cannot read `{line}` in a lints table"),
                ));
            }
            continue;
        };
        let mut path = table.clone();
        path.extend(key_parts(key));
        if !concerns_lints(&path) {
            continue;
        }
        let is_inheritance = (path == ["lints", "workspace"] && value.trim() == "true")
            || (path == ["lints"] && is_workspace_true(value));
        if is_inheritance {
            inherits = true;
        } else {
            hits.push(hit(
                line_number,
                format!("`{}` replaces or edits the workspace lints; only `workspace = true` is allowed", path.join(".")),
            ));
        }
    }
    if !inherits {
        hits.push(hit(
            0,
            "no `[lints] workspace = true`: the member would not inherit `unsafe_code = \"forbid\"`".into(),
        ));
    }
    hits
}

fn is_workspace_true(value: &str) -> bool {
    inline_entries(value).is_some_and(|entries| {
        entries.len() == 1 && entries[0].0 == ["workspace"] && entries[0].1.trim() == "true"
    })
}

fn normalized(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| if c == '\'' { '"' } else { c })
        .collect()
}

/// The lints tables of `manifest` at `place`, or the first line that is not the plain
/// `[<prefix>.<tool>]` + `name = value` form.
pub(crate) fn lint_table(manifest: &str, place: Where) -> Result<LintTable, ConfigHit> {
    if let Some(found) = multiline_string(manifest) {
        return Err(found);
    }
    let prefix = place.prefix();
    let mut table = LintTable::new();
    let mut tool: Option<String> = None;
    let mut path: Vec<String> = Vec::new();
    for (index, raw) in manifest.lines().enumerate() {
        let line_number = index + 1;
        let line = without_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            let header = header
                .trim_start_matches('[')
                .trim_end()
                .trim_end_matches(']');
            path = key_parts(header);
            tool = None;
            if under(&path, prefix) {
                if path.len() == prefix.len() + 1 {
                    tool = path.last().cloned();
                } else {
                    return Err(hit(
                        line_number,
                        format!(
                            "cannot read `[{header}]`; write one `[{}.<tool>]` table with `name = value` lines",
                            prefix.join(".")
                        ),
                    ));
                }
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            if tool.is_some() {
                return Err(hit(
                    line_number,
                    format!("cannot read `{line}` in a lints table"),
                ));
            }
            continue;
        };
        let mut full = path.clone();
        full.extend(key_parts(key));
        let Some(tool) = &tool else {
            if concerns_lints(&full) && full != ["lints", "workspace"] {
                return Err(hit(
                    line_number,
                    format!(
                        "cannot read `{}`; write the lints as `[{}.<tool>]` tables",
                        full.join("."),
                        prefix.join(".")
                    ),
                ));
            }
            continue;
        };
        let name = key_parts(key);
        let [name] = name.as_slice() else {
            return Err(hit(
                line_number,
                format!(
                    "cannot read the dotted key `{}` in a lints table",
                    key.trim()
                ),
            ));
        };
        let entry = (tool.clone(), name.replace('-', "_"));
        if table.insert(entry, normalized(value)).is_some() {
            return Err(hit(line_number, format!("lint `{name}` is set twice")));
        }
    }
    Ok(table)
}

/// The leaf table must be the workspace table with `unsafe_code` at `deny` and the extra
/// entries added.
fn check_leaf_table(leaf_text: &str, root: &LintTable, report: &mut Report) {
    let own = match lint_table(leaf_text, Where::Member) {
        Ok(own) => own,
        Err(found) => return push_leaf(report, &format!("line {}: {}", found.line, found.detail)),
    };
    let mut expected = root.clone();
    expected.insert(
        ("rust".to_owned(), "unsafe_code".to_owned()),
        "\"deny\"".to_owned(),
    );
    for (tool, lint) in rules::WIN32_EXTRA_LINTS {
        expected.insert(
            ((*tool).to_owned(), (*lint).to_owned()),
            "\"deny\"".to_owned(),
        );
    }
    for (key, want) in &expected {
        match own.get(key) {
            Some(have) if have == want => {}
            Some(have) => push_leaf(
                report,
                &format!("`{}.{}` is `{have}`, expected `{want}`", key.0, key.1),
            ),
            None => push_leaf(
                report,
                &format!("`{}.{}` is missing, expected `{want}`", key.0, key.1),
            ),
        }
    }
    for key in own.keys().filter(|key| !expected.contains_key(*key)) {
        push_leaf(
            report,
            &format!(
                "`{}.{}` is not in the workspace table nor in the extra entries of the ADR",
                key.0, key.1
            ),
        );
    }
}

fn push_leaf(report: &mut Report, what: &str) {
    report.push(
        Rule::UnsafeLeaf,
        rules::WIN32_CRATE,
        format!("Cargo.toml: lints table differs from the workspace one: {what} (ADR 0004 section 11: `unsafe_code` is `deny`, `clippy::undocumented_unsafe_blocks` and `clippy::multiple_unsafe_ops_per_block` are added, nothing else changes)"),
    );
}

/// The `windows-sys` entries of the leaf carry exactly the closed feature list.
fn check_windows_sys(leaf: &Member<'_>, report: &mut Report) -> Result<(), Error> {
    let mut wanted: Vec<&str> = rules::WIN32_SYS_FEATURES.to_vec();
    wanted.sort_unstable();
    for dependency in array_field(leaf.package, "dependencies")? {
        if string_field(dependency, "name")? != rules::WIN32_SYS_PACKAGE {
            continue;
        }
        let kind = dependency_kind(dependency)?;
        let mut features = string_array_field(dependency, "features")?;
        features.sort_unstable();
        if features != wanted {
            push_sys(
                report,
                &format!(
                    "{kind} dependency has features [{}], the closed list is [{}]",
                    features.join(", "),
                    wanted.join(", ")
                ),
            );
        }
    }
    if let Some(features) = leaf.package.get("features").and_then(Value::as_object) {
        for (name, members) in features {
            let forwards = members.as_array().is_some_and(|items| {
                items.iter().filter_map(Value::as_str).any(|item| {
                    item.starts_with("windows-sys/") || item.starts_with("windows-sys?/")
                })
            });
            if forwards {
                push_sys(
                    report,
                    &format!(
                        "feature `{name}` turns on a `windows-sys` feature; the list is closed in the dependency entry"
                    ),
                );
            }
        }
    }
    Ok(())
}

fn push_sys(report: &mut Report, what: &str) {
    report.push(
        Rule::UnsafeLeaf,
        rules::WIN32_CRATE,
        format!(
            "Cargo.toml: windows-sys: {what} (ADR 0004 section 11, `rules::WIN32_SYS_FEATURES`)"
        ),
    );
}

#[cfg(test)]
mod tests;
