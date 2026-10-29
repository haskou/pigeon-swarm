// SPDX-License-Identifier: AGPL-3.0-only
//! The per-member half of [`super::check`] (PS-748): the root `clippy.toml`,
//! each member's own file compared with the list, and the build-file scan for
//! `CLIPPY_CONF_DIR`.

use super::config::{self, ARRAY_KEYS, Array, CRATE_MARKER, Config};
use super::list::{Ban, BanList, FormatError, Lint};
use super::{LIST_PATH, WORKSPACE_LABEL, closure_of, reaches, read_text};
use crate::closure::Graph;
use crate::error::{Error, FileAction};
use crate::metadata::Member;
use crate::report::{Report, Rule};
use std::path::Path;

/// Build files that could set `CLIPPY_CONF_DIR`.
const CONF_DIR_FILES: &[&str] = &[
    "justfile",
    "dev",
    "Dockerfile",
    "tools/dev/Dockerfile",
    ".cargo/config.toml",
    ".cargo/config",
    ".config/nextest.toml",
];

/// The `clippy.toml` at the workspace root holds the two root keys and no
/// list: a crate without its own file would fall back to it.
pub(super) fn root_file(workspace_root: &Path, report: &mut Report) -> Result<usize, Error> {
    let path = workspace_root.join("clippy.toml");
    let text = read_text(&path)?;
    let label = "clippy.toml";
    match config::parse(&text) {
        Err(problem) => push_format(report, WORKSPACE_LABEL, label, &problem),
        Ok(parsed) => {
            for problem in root_key_problems(&parsed) {
                report.push(
                    Rule::ClippyBans,
                    WORKSPACE_LABEL,
                    format!("{label}: {problem}"),
                );
            }
            if parsed.methods.present || parsed.types.present {
                report.push(
                    Rule::ClippyBans,
                    WORKSPACE_LABEL,
                    format!("{label}: the root file holds the two root keys only; bans live in the member files, generated from {LIST_PATH}"),
                );
            }
        }
    }
    Ok(1)
}

fn push_format(report: &mut Report, crate_name: &str, file: &str, problem: &FormatError) {
    report.push(
        Rule::ClippyBans,
        crate_name,
        format!("{file}:{}: {}", problem.line, problem.reason),
    );
}

fn root_key_problems(parsed: &Config) -> Vec<String> {
    let mut problems = Vec::new();
    for (key, value) in [
        ("allow-unwrap-in-tests", parsed.allow_unwrap_in_tests),
        ("allow-expect-in-tests", parsed.allow_expect_in_tests),
    ] {
        if value != Some(true) {
            problems.push(format!(
                "root key `{key} = true` is missing (clippy reads one file only, so every file repeats it)"
            ));
        }
    }
    problems
}

/// Compares one member's file with the list; returns 1.
pub(super) fn member_file(
    workspace_root: &Path,
    member: &Member<'_>,
    list: &BanList,
    graph: &Graph<'_>,
    report: &mut Report,
) -> Result<usize, Error> {
    let shown = member
        .directory
        .strip_prefix(workspace_root)
        .unwrap_or(&member.directory)
        .join("clippy.toml")
        .display()
        .to_string();
    if member.directory.join(".clippy.toml").exists() {
        report.push(
            Rule::ClippyBans,
            member.name,
            format!(
                "{shown}: a `.clippy.toml` sits beside the file and clippy may read it instead"
            ),
        );
    }
    let path = member.directory.join("clippy.toml");
    if !path.is_file() {
        report.push(
            Rule::ClippyBans,
            member.name,
            format!("{shown}: the member has no clippy.toml of its own, so clippy falls back to the root file, which holds no bans"),
        );
        return Ok(0);
    }
    let parsed = match config::parse(&read_text(&path)?) {
        Ok(parsed) => parsed,
        Err(problem) => {
            push_format(report, member.name, &shown, &problem);
            return Ok(1);
        }
    };
    let Some(start) = graph.local_index(member.name) else {
        report.push(
            Rule::ClippyBans,
            member.name,
            format!("{shown}: the member is not a package of Cargo.lock, so its dependency closure is unknown and no entry can be matched to it"),
        );
        return Ok(1);
    };
    let closure = closure_of(graph, start);
    let reaching: Vec<&Ban> = list
        .bans
        .iter()
        .filter(|ban| {
            reaches(
                ban,
                closure.iter().map(|&index| {
                    let package = graph.packages[index];
                    (package.name.as_str(), package.version.as_str())
                }),
            )
        })
        .collect();
    for problem in member_problems(&parsed, &reaching) {
        report.push(Rule::ClippyBans, member.name, format!("{shown}: {problem}"));
    }
    Ok(1)
}

/// What is wrong with `parsed` for a member the list entries `reaching` reach.
#[must_use]
pub fn member_problems(parsed: &Config, reaching: &[&Ban]) -> Vec<String> {
    let mut problems = root_key_problems(parsed);
    for (lint, key) in [(Lint::Methods, ARRAY_KEYS.0), (Lint::Types, ARRAY_KEYS.1)] {
        let expected: Vec<&Ban> = reaching
            .iter()
            .copied()
            .filter(|ban| ban.kind.lint() == lint)
            .collect();
        problems.extend(array_problems(key, parsed.array(lint), &expected));
    }
    problems
}

fn array_problems(key: &str, array: &Array, expected: &[&Ban]) -> Vec<String> {
    let mut problems = Vec::new();
    if !array.present {
        return vec![format!(
            "`{key}` is missing (write it with the crate marker, even when empty)"
        )];
    }
    if !array.has_marker {
        problems.push(format!(
            "`{key}` has no crate marker line `{}`: shared entries go above it, the crate's own below",
            CRATE_MARKER.trim()
        ));
    }
    for entry in array.shared.iter().chain(&array.own) {
        if entry.allow_invalid {
            problems.push(format!(
                "line {}: `{}` has `allow-invalid`, which hides a path that names nothing",
                entry.line, entry.path
            ));
        }
    }
    problems.extend(shared_problems(key, array, expected));
    for (index, entry) in array.own.iter().enumerate() {
        if expected.iter().any(|ban| ban.path == entry.path) {
            problems.push(format!(
                "line {}: `{}` below the marker restates a shared entry",
                entry.line, entry.path
            ));
        }
        if array.own[..index]
            .iter()
            .any(|earlier| earlier.path == entry.path)
        {
            problems.push(format!(
                "line {}: `{}` is listed twice",
                entry.line, entry.path
            ));
        }
    }
    problems
}

fn shared_problems(key: &str, array: &Array, expected: &[&Ban]) -> Vec<String> {
    let mut problems = Vec::new();
    for ban in expected {
        match array.shared.iter().find(|entry| entry.path == ban.path) {
            None => problems.push(format!(
                "`{key}` lacks the shared entry `{}` ({})",
                ban.path, ban.source
            )),
            Some(entry) if entry.reason != ban.reason => problems.push(format!(
                "line {}: shared entry `{}` was changed (its reason differs from {LIST_PATH})",
                entry.line, ban.path
            )),
            Some(_) => {}
        }
    }
    for entry in &array.shared {
        if !expected.iter().any(|ban| ban.path == entry.path) {
            problems.push(format!(
                "line {}: `{}` above the marker is not a shared entry that reaches this member; a crate-specific entry goes below the marker",
                entry.line, entry.path
            ));
        }
    }
    let order_of = |paths: Vec<&str>| paths.join(",");
    let present: Vec<&str> = expected
        .iter()
        .filter(|ban| array.shared.iter().any(|entry| entry.path == ban.path))
        .map(|ban| ban.path.as_str())
        .collect();
    let written: Vec<&str> = array
        .shared
        .iter()
        .filter(|entry| expected.iter().any(|ban| ban.path == entry.path))
        .map(|entry| entry.path.as_str())
        .collect();
    if problems.is_empty() && order_of(present) != order_of(written) {
        problems.push(format!(
            "`{key}`: the shared entries are not in the order of {LIST_PATH}"
        ));
    }
    problems
}

/// Directories of `tools/` the scan does not enter: the guard fixtures name
/// anything on purpose, and build output is not a build file.
const SKIPPED_DIRECTORIES: &[&str] = &["fixtures", "target", "node_modules"];

/// A build file that sets `CLIPPY_CONF_DIR` redirects clippy to another file.
///
/// Scanned: the named build files (nextest configuration included, since a
/// setup script or `[profile.*.env]` entry there reaches every test run), and
/// every file under `tools/` except Rust sources, which cannot set the
/// variable for a clippy run other than through the test helper that removes it
/// (`tools/guards/tests/clippy_bans.rs`).
pub(super) fn conf_dir_scan(workspace_root: &Path, report: &mut Report) -> Result<(), Error> {
    let mut files: Vec<std::path::PathBuf> = CONF_DIR_FILES
        .iter()
        .map(|name| workspace_root.join(name))
        .collect();
    collect_build_files(&workspace_root.join("tools"), &mut files)?;
    files.sort();
    files.dedup();
    for path in files.into_iter().filter(|path| path.is_file()) {
        if read_text(&path)?.contains("CLIPPY_CONF_DIR") {
            let shown = path.strip_prefix(workspace_root).unwrap_or(&path).display();
            report.push(
                Rule::ClippyBans,
                WORKSPACE_LABEL,
                format!("{shown}: names CLIPPY_CONF_DIR, which points clippy at a file other than the member's clippy.toml"),
            );
        }
    }
    Ok(())
}

/// Every file under `directory` that is not a Rust source, symlinks not followed.
fn collect_build_files(directory: &Path, files: &mut Vec<std::path::PathBuf>) -> Result<(), Error> {
    if !directory.is_dir() {
        return Ok(());
    }
    let listing = |source| Error::io(FileAction::List, directory, source);
    for entry in std::fs::read_dir(directory).map_err(listing)? {
        let entry = entry.map_err(listing)?;
        let path = entry.path();
        let kind = entry.file_type().map_err(listing)?;
        if kind.is_dir() {
            let name = entry.file_name();
            if !SKIPPED_DIRECTORIES.iter().any(|skipped| name == *skipped) {
                collect_build_files(&path, files)?;
            }
        } else if kind.is_file() && path.extension().is_none_or(|extension| extension != "rs") {
            files.push(path);
        }
    }
    Ok(())
}
