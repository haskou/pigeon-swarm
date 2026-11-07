// SPDX-License-Identifier: AGPL-3.0-only
//! Runs the lint-suppression scans ([`crate::lintscan`] on sources,
//! [`crate::lintconfig`] on manifests and build files) and turns their hits
//! into [`Rule::LintSuppression`] violations (PS-098).

use crate::clippycfg;
use crate::error::{Error, FileAction};
use crate::lintconfig::{self, ConfigHit};
use crate::lintflags;
use crate::lintscan::{self, Form, Silenced};
use crate::metadata::{Member, string_field};
use crate::report::{Report, Rule};
use crate::rules;
use crate::suppression_sites;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Who a violation in a workspace-level file is reported under.
const WORKSPACE_LABEL: &str = "(workspace)";

/// Build files at the workspace root that can carry compiler flags.
const ROOT_FLAG_FILES: &[&str] = &[
    "justfile",
    ".cargo/config.toml",
    ".cargo/config",
    // The toolchain wrapper and the image it runs (`ENV RUSTFLAGS=…`).
    "dev",
    "Dockerfile",
    "tools/dev/Dockerfile",
    // The other images the gate builds and runs (PS-918): an `ENV RUSTFLAGS=…` there
    // reaches every build inside the image, like the one in the dev image.
    "tools/dev/wasm/Dockerfile",
    "tools/guards/keylint/Dockerfile",
    "tools/refactor/Dockerfile",
    "e2e/cli/Dockerfile",
];

/// Directories (relative to the workspace root) whose `*.sh` files run in CI
/// (`tools/dev/ci-stages.sh` and its neighbours; the wasm and key-type lint
/// harnesses, PS-918). Only the files directly inside are read, never the
/// fixtures and sources below them.
const SCRIPT_DIRECTORIES: &[&str] = &["tools/dev", "tools/dev/wasm", "tools/guards/keylint"];

/// Reports the suppressions in one Rust source file of `crate_name`.
/// `relative_path` is relative to the crate directory and uses `/`. A guarded
/// lint may be suppressed where [`suppression_sites::suppression_allowed`] says so; a
/// group never.
pub(crate) fn check_source(crate_name: &str, relative_path: &str, src: &str, report: &mut Report) {
    for found in lintscan::suppressions(src) {
        let (what, allowed) = match &found.silenced {
            Silenced::Lint(lint) => (
                format!("clippy::{lint}"),
                suppression_sites::suppression_allowed(
                    crate_name,
                    relative_path,
                    lint,
                    found.gated,
                ),
            ),
            Silenced::Group(group) => (group.clone(), false),
        };
        if allowed {
            continue;
        }
        let action = match found.form {
            Form::Attribute(attribute) => format!(
                "`{attribute}({what})` silences the `clippy.toml` lists of disallowed methods and types"
            ),
            Form::Mention => format!(
                "`{what}` is named outside a `deny`/`forbid` attribute (a macro can turn the name into an `allow`)"
            ),
        };
        report.push(
            Rule::LintSuppression,
            crate_name,
            format!(
                "{relative_path}:{}: {action} (ADR 0002 section 2.4); only the files with a row in tools/guards/keylint/suppression-sites.txt may",
                found.line
            ),
        );
    }
}

/// Reads the manifests of the workspace and its member crates, and the build
/// files that can carry compiler flags, and reports every suppression. Returns
/// how many files were read, so a run that read nothing is visible.
///
/// # Errors
/// If the root manifest or a member manifest cannot be read. Optional build
/// files (`justfile`, cargo config, scripts, `dev`, the `Dockerfile`s) are skipped when absent.
pub(crate) fn check_configuration(
    workspace_root: &Path,
    members: &[Member<'_>],
    report: &mut Report,
) -> Result<usize, Error> {
    // The workspace manifest first; a member whose manifest is the root one
    // (a single-crate workspace) is reported under its own name.
    // A table that does not parse allows nothing: stop with the reason instead of a wall of hits.
    suppression_sites::table()?;
    let mut manifests: BTreeMap<PathBuf, &str> = BTreeMap::new();
    manifests.insert(workspace_root.join("Cargo.toml"), WORKSPACE_LABEL);
    for member in members {
        manifests.insert(member.directory.join("Cargo.toml"), member.name);
    }
    let mut read = 0;
    for (manifest, label) in &manifests {
        let text = read_text(manifest)?;
        read += 1;
        let mut hits = lintconfig::manifest_suppressions(&text);
        hits.extend(lintconfig::negative_control_enabling(
            &text,
            label,
            rules::NEGATIVE_CONTROL_CRATES,
        ));
        report_hits(report, label, workspace_root, manifest, &hits);
        clippycfg::check_manifest(label, &shown_path(workspace_root, manifest), &text, report);
    }
    for path in flag_files(workspace_root, members)? {
        let text = read_text(&path)?;
        read += 1;
        let hits = lintflags::flag_suppressions(&text);
        report_hits(report, WORKSPACE_LABEL, workspace_root, &path, &hits);
        // Cargo reads cfg expressions from its config files; the other build files carry flags.
        if path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|directory| directory == ".cargo")
        {
            let shown = shown_path(workspace_root, &path);
            clippycfg::check_manifest(WORKSPACE_LABEL, &shown, &text, report);
        }
    }
    Ok(read)
}

fn shown_path(workspace_root: &Path, path: &Path) -> String {
    path.strip_prefix(workspace_root)
        .unwrap_or(path)
        .display()
        .to_string()
}

fn read_text(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::io(FileAction::Read, path, source))
}

fn report_hits(
    report: &mut Report,
    label: &str,
    workspace_root: &Path,
    path: &Path,
    hits: &[ConfigHit],
) {
    let shown = path.strip_prefix(workspace_root).unwrap_or(path).display();
    for hit in hits {
        report.push(
            Rule::LintSuppression,
            label,
            format!(
                "{shown}:{}: {} (ADR 0002 section 2.4: nothing may silence the `clippy.toml` lists)",
                hit.line, hit.detail
            ),
        );
    }
}

/// The existing build files that can carry compiler flags.
fn flag_files(workspace_root: &Path, members: &[Member<'_>]) -> Result<Vec<PathBuf>, Error> {
    let mut files = Vec::new();
    for name in ROOT_FLAG_FILES {
        files.push(workspace_root.join(name));
    }
    for member in members {
        files.push(member.directory.join(".cargo/config.toml"));
        files.push(member.directory.join(".cargo/config"));
    }
    files.retain(|path| path.is_file());
    for directory in SCRIPT_DIRECTORIES {
        let directory = workspace_root.join(directory);
        if !directory.is_dir() {
            continue;
        }
        let entries = std::fs::read_dir(&directory)
            .map_err(|source| Error::io(FileAction::List, &directory, source))?;
        for entry in entries {
            let path = entry
                .map_err(|source| Error::io(FileAction::List, &directory, source))?
                .path();
            if path.extension().is_some_and(|extension| extension == "sh") {
                files.push(path);
            }
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

/// The workspace root of `metadata`, for [`check_configuration`].
pub(crate) fn workspace_root(metadata: &serde_json::Value) -> Result<&Path, Error> {
    Ok(Path::new(string_field(metadata, "workspace_root")?))
}
