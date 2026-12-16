// SPDX-License-Identifier: AGPL-3.0-only
//! Runs the lint-suppression scan of the manifests ([`crate::lintconfig`]) and turns
//! its hits into [`Rule::LintSuppression`] violations.

use crate::clippycfg;
use crate::error::{Error, FileAction};
use crate::lintconfig::{self, ConfigHit};
use crate::metadata::{Member, string_field};
use crate::report::{Report, Rule};
use crate::rules;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Who a violation in a workspace-level file is reported under.
const WORKSPACE_LABEL: &str = "(workspace)";

/// Reads the manifests of the workspace and its member crates and reports every
/// suppression. Returns how many files were read, so a run that read nothing is
/// visible.
///
/// # Errors
/// If the root manifest or a member manifest cannot be read.
pub(crate) fn check_configuration(
    workspace_root: &Path,
    members: &[Member<'_>],
    report: &mut Report,
) -> Result<usize, Error> {
    // The workspace manifest first; a member whose manifest is the root one
    // (a single-crate workspace) is reported under its own name.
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

/// The workspace root of `metadata`, for [`check_configuration`].
pub(crate) fn workspace_root(metadata: &serde_json::Value) -> Result<&Path, Error> {
    Ok(Path::new(string_field(metadata, "workspace_root")?))
}
