// SPDX-License-Identifier: AGPL-3.0-only
//! The repository-wide parts of the clippy-cfg rule: the tracked files that are no member source,
//! and the pins of [`super::scripts`] and [`super::locks`].
//!
//! Members are scanned with their sources ([`crate::scope`]). Everything else reads the tracked
//! file list ([`crate::tracked`]), never a module tree or `cargo metadata` of a tooling workspace:
//! 1. every tracked `Cargo.toml` and `.cargo` config file (those of the root and the members are
//!    read by the lint-suppression rule) gets the `cfg` group rule;
//! 2. every tracked `*.rs` under `tools/` gets the source rule ([`scope::scan_tooling_sources`]);
//! 3. every tracked `build.rs` and `Cargo.lock` under `tools/` is pinned by a reviewed digest.
//!
//! The one exemption is a closed list of exact fixture trees ([`EXEMPT_FIXTURE_TREES`]): planted
//! workspaces that nothing compiles with clippy; a row whose directory is gone is stale. A compiled
//! reference into such a tree and a build script that a manifest renames are row 6 of ADR 0004
//! section 10 (`tools/` is a gate path). A tracked link or gitlink under `tools/` is a
//! [`Rule::SourceScope`] finding ([`crate::scope::report_links`]).

use super::{cargoconfig, check_manifest, locks, scripts};
use crate::buildcode;
use crate::error::{Error, FileAction};
use crate::metadata::Member;
use crate::report::{Report, Rule};
use crate::scope;
use crate::tracked::{Entry, EntryKind, Tracked, resolve, within};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Who a finding of the tracked-file pass is reported under.
const TOOLING_LABEL: &str = "(tooling)";

/// Present in a workspace that holds the guard tool, which is when the build-script pins apply.
const GUARD_MANIFEST: &str = "tools/guards/Cargo.toml";

/// True where the workspace at `workspace_root` holds the guard tool: the repository itself, not a
/// hand-written fixture workspace.
fn guard_present(workspace_root: &Path) -> bool {
    resolve(workspace_root).join(GUARD_MANIFEST).is_file()
}

/// The tooling tree, relative to the workspace root.
const TOOLS_DIRECTORY: &str = "tools";

/// The fixture trees under `tools/` that the scan skips, relative to the workspace root. Each holds
/// planted workspaces or overlay files for the tests of a tool and is compiled by nothing.
pub const EXEMPT_FIXTURE_TREES: &[&str] = &[
    "tools/flows/fixtures",
    "tools/guards/fixtures",
    "tools/guards/keylint/fixtures",
    "tools/guards/src/clippybans/fixtures",
];

/// Runs the tracked-file pass and the pins; returns how many manifests and config files it read
/// (the Rust files are counted by the source scans).
///
/// # Errors
/// If a tracked file or a directory cannot be read, or a member's build scripts cannot be listed.
pub(crate) fn check(
    workspace_root: &Path,
    members: &[Member<'_>],
    tracked: &Tracked,
    report: &mut Report,
) -> Result<usize, Error> {
    check_with(
        workspace_root,
        members,
        tracked,
        report,
        locks::REVIEWED_TOOLING_LOCKS,
    )
}

/// [`check`] with the table of reviewed tooling locks given (the tests plant their own).
pub(super) fn check_with(
    workspace_root: &Path,
    members: &[Member<'_>],
    tracked: &Tracked,
    report: &mut Report,
    reviewed_locks: &[locks::ReviewedLock],
) -> Result<usize, Error> {
    let root = resolve(workspace_root);
    let exempt: Vec<PathBuf> = EXEMPT_FIXTURE_TREES
        .iter()
        .map(|tree| root.join(tree))
        .filter(|path| path.is_dir())
        .map(|path| resolve(&path))
        .collect();
    let guard_present = guard_present(&root);
    cargoconfig::check(&root, &exempt, report)?;
    if guard_present {
        stale_exempt_rows(&root, report);
    }
    scope::report_links(
        tracked,
        TOOLS_DIRECTORY,
        TOOLING_LABEL,
        EXEMPT_FIXTURE_TREES,
        report,
    );
    let mut scripts_found: BTreeMap<String, String> = BTreeMap::new();
    for member in members {
        record_build_scripts(&root, member, &mut scripts_found)?;
    }
    let read_elsewhere = lint_rule_manifests(tracked, members)?;
    let mut locks_found: BTreeMap<String, String> = BTreeMap::new();
    let mut read = 0;
    let files = tracked
        .under("")
        .filter(|entry| entry.kind == EntryKind::File && !is_exempt(entry));
    for entry in files {
        let path = tracked.root().join(&entry.path);
        let (folder, name) = entry.path.rsplit_once('/').unwrap_or(("", &entry.path));
        let is_config =
            matches!(name, "config" | "config.toml") && folder.rsplit('/').next() == Some(".cargo");
        if (name == "Cargo.toml" || is_config) && !read_elsewhere.contains(entry.path.as_str()) {
            check_manifest(TOOLING_LABEL, &entry.path, &read_text(&path)?, report);
            read += 1;
        }
        if within(&entry.path, TOOLS_DIRECTORY) && matches!(name, "Cargo.lock" | "build.rs") {
            let bytes = std::fs::read(&path)
                .map_err(|source| Error::io(FileAction::Read, &path, source))?;
            let digest = scripts::hex_digest(&bytes);
            if name == "build.rs" {
                scripts_found.insert(entry.path.clone(), digest);
            } else {
                report_forbidden_packages(&entry.path, &bytes, report);
                locks_found.insert(entry.path.clone(), digest);
            }
        }
    }
    scope::scan_tooling_sources(tracked, TOOLS_DIRECTORY, (TOOLING_LABEL, report))?;
    if guard_present {
        pin_problems(report, (&scripts_found, &locks_found), reviewed_locks);
    }
    Ok(read)
}

/// Whether `entry` lies in an exempt fixture tree.
fn is_exempt(entry: &Entry) -> bool {
    EXEMPT_FIXTURE_TREES
        .iter()
        .any(|tree| within(&entry.path, tree))
}

/// The manifests and config files that the lint-suppression rule already reads for the clippy-cfg
/// rule (the root's and every member's), as paths below the scan root.
fn lint_rule_manifests(
    tracked: &Tracked,
    members: &[Member<'_>],
) -> Result<BTreeSet<String>, Error> {
    let mut folders = vec![String::new()];
    for member in members {
        folders.push(tracked.relative(&member.directory)?);
    }
    let mut paths = BTreeSet::new();
    for folder in folders {
        let prefix = if folder.is_empty() {
            String::new()
        } else {
            format!("{folder}/")
        };
        for name in ["Cargo.toml", ".cargo/config.toml", ".cargo/config"] {
            paths.insert(format!("{prefix}{name}"));
        }
    }
    Ok(paths)
}

/// Reports a tooling lock that holds a forbidden package.
fn report_forbidden_packages(shown_path: &str, lock: &[u8], report: &mut Report) {
    for name in locks::forbidden_packages(&String::from_utf8_lossy(lock)) {
        report.push(
            Rule::ClippyCfg,
            TOOLING_LABEL,
            format!("{shown_path}: the lock holds `{name}`, which can join identifiers or tell the toolchains apart and so spell a cfg predicate no text names; no tooling workspace may depend on it"),
        );
    }
}

/// Reports what is wrong between the repository-wide tables (reviewed build scripts and tooling
/// locks) and what the pass found: `found` is the digests of the build scripts and of the tooling
/// locks.
fn pin_problems(
    report: &mut Report,
    found: (&BTreeMap<String, String>, &BTreeMap<String, String>),
    reviewed_locks: &[locks::ReviewedLock],
) {
    let (scripts_found, locks_found) = found;
    for problem in scripts::problems(scripts::REVIEWED_BUILD_SCRIPTS, scripts_found) {
        report.push(Rule::ClippyCfg, TOOLING_LABEL, problem);
    }
    for problem in locks::problems(reviewed_locks, locks_found) {
        report.push(Rule::ClippyCfg, TOOLING_LABEL, problem);
    }
}

/// Reports a row of [`EXEMPT_FIXTURE_TREES`] whose directory is gone.
fn stale_exempt_rows(root: &Path, report: &mut Report) {
    for tree in EXEMPT_FIXTURE_TREES {
        if !root.join(tree).is_dir() {
            report.push(
                Rule::ClippyCfg,
                TOOLING_LABEL,
                format!("{tree}: an exempt fixture tree of EXEMPT_FIXTURE_TREES (tools/guards/src/clippycfg/tooling.rs) that no longer exists; remove the row"),
            );
        }
    }
}

/// Adds every build script of `member` (its custom-build targets, however the manifest names
/// them) with the digest of its bytes, by workspace-relative path.
fn record_build_scripts(
    root: &Path,
    member: &Member<'_>,
    found: &mut BTreeMap<String, String>,
) -> Result<(), Error> {
    for script in buildcode::build_scripts(member)? {
        let path = resolve(&member.directory.join(script));
        let bytes =
            std::fs::read(&path).map_err(|source| Error::io(FileAction::Read, &path, source))?;
        let shown = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        found.insert(shown, scripts::hex_digest(&bytes));
    }
    Ok(())
}

fn read_text(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::io(FileAction::Read, path, source))
}
