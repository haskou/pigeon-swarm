// SPDX-License-Identifier: AGPL-3.0-only
//! The tooling workspaces under `tools/`, and the repository-wide pins of [`super::scripts`].
//!
//! The members of the root workspace are scanned with the rest of their sources
//! ([`crate::scope`]). The tooling crates (`tools/guards`, the keylint workspace,
//! `tools/dev/selftest` and any crate added under `tools/`) are workspaces of their own. Their scope
//! is what cargo says it is, not what a directory walk sees:
//! 1. the walk of `tools/` finds every `Cargo.toml` (and `.cargo/config*` file) outside the
//!    exempt fixture trees, and `cargo metadata --no-deps --offline` of each gives the packages of
//!    its workspace, path dependencies inside the workspace included;
//! 2. each package is scanned like a member ([`crate::scope::scan_sources`] in
//!    [`crate::scope::ScanMode::Tooling`]): every tracked `.rs` file under the crate directory
//!    ([`crate::tracked`]), outside the exempt fixture trees and the packages nested below it.
//! 3. every other tracked `.rs` file under `tools/` outside the exempt trees, which no package
//!    holds (a file beside no manifest, or below a manifest that has no package), is read with the
//!    clippy-cfg rule and the reference checks ([`crate::scope::scan_loose_files`]).
//!
//! The one exemption is a closed list of exact fixture trees ([`EXEMPT_FIXTURE_TREES`]): the
//! planted workspaces and overlay trees the guards' own tests feed to the guards, which nothing
//! compiles with clippy. The exemption is never by directory name. It is closed from the inside: a
//! package of a tooling workspace that lies in such a tree is a finding. A new fixture tree needs a
//! row here, and in the real repository a row whose directory is gone fails as stale. A target
//! source inside its own package is not followed (ADR 0004 section 10, row 6).
//!
//! The disk walk of `tools/` is not followed through a symbolic link; one that points at Rust code
//! or a manifest is a finding, because the walk would not see what cargo compiles through it.
//! Every tracked symbolic link and gitlink under `tools/` outside the exempt trees is also a
//! [`Rule::SourceScope`] finding of the tracked listing ([`crate::scope::report_links`]), whatever
//! it points at.

use super::{Finding, atomstrings, locks, scripts};
use crate::buildcode;
use crate::error::{Error, FileAction};
use crate::metadata::{self, Member};
use crate::randscan;
use crate::report::{Report, Rule};
use crate::scope::{self, ScanMode, SourceChecks};
use crate::tracked::{Tracked, resolve};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Who a finding of the tooling walk is reported under.
const TOOLING_LABEL: &str = "(tooling)";

/// Present in a workspace that holds the guard tool, which is when the build-script pins apply.
const GUARD_MANIFEST: &str = "tools/guards/Cargo.toml";

/// True where the workspace at `workspace_root` holds the guard tool: the repository itself, not a
/// hand-written fixture workspace.
pub(super) fn guard_present(workspace_root: &Path) -> bool {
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

/// What the walk of `tools/` found.
#[derive(Default)]
struct Tree {
    manifests: Vec<PathBuf>,
    /// `Cargo.lock` files: the holder of the procedural macros a tooling workspace can load.
    lockfiles: Vec<PathBuf>,
    /// `.cargo/config.toml` and `.cargo/config`: cargo reads cfg expressions from them.
    configs: Vec<PathBuf>,
    symlinks: Vec<PathBuf>,
}

/// Scans the tooling workspaces and checks the build-script pins; returns how many manifests and
/// config files it read (the Rust files are counted by the crate scans).
///
/// # Errors
/// If a directory or file cannot be read, or `cargo metadata` fails for a tooling manifest.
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
        atomstrings::REVIEWED_ATOM_STRINGS,
    )
}

/// [`check`] with the tables of reviewed tooling locks and reviewed string files given (the tests
/// plant their own).
pub(super) fn check_with(
    workspace_root: &Path,
    members: &[Member<'_>],
    tracked: &Tracked,
    report: &mut Report,
    reviewed_locks: &[locks::ReviewedLock],
    reviewed_strings: &[atomstrings::ReviewedStrings],
) -> Result<usize, Error> {
    let root = resolve(workspace_root);
    let tools = root.join(TOOLS_DIRECTORY);
    let exempt: Vec<PathBuf> = EXEMPT_FIXTURE_TREES
        .iter()
        .map(|tree| root.join(tree))
        .filter(|path| path.is_dir())
        .map(|path| resolve(&path))
        .collect();
    let guard_present = guard_present(&root);
    let applied_strings = if guard_present { reviewed_strings } else { &[] };
    super::cargoconfig::check(&root, &exempt, report)?;
    if guard_present {
        stale_gate_rows(&root, report)?;
        stale_exempt_rows(&root, report);
    }
    let mut tree = Tree::default();
    if tools.is_dir() {
        walk(&tools, &exempt, &mut tree)?;
    }
    tree.manifests.sort();
    tree.lockfiles.sort();
    tree.configs.sort();
    for path in &tree.symlinks {
        report.push(
            Rule::ClippyCfg,
            TOOLING_LABEL,
            format!(
                "{}: symbolic link to Rust code or a manifest in the tooling tree (the clippy-cfg scan does not follow links, so it would not see what cargo compiles through it)",
                shown(&root, path)
            ),
        );
    }
    scope::report_links(
        tracked,
        "tools",
        TOOLING_LABEL,
        EXEMPT_FIXTURE_TREES,
        report,
    );
    let mut read = 0;
    let locks_found = read_locks(&root, &tree.lockfiles, report)?;
    for path in tree.manifests.iter().chain(&tree.configs) {
        let text = read_text(path)?;
        read += 1;
        push_all(
            report,
            &shown(&root, path),
            &super::manifest_findings(&text),
        );
    }
    let metadata: Vec<serde_json::Value> = tree
        .manifests
        .iter()
        .map(|manifest| metadata::cargo_metadata(manifest))
        .collect::<Result<_, _>>()?;
    let packages = unique_packages(&metadata)?;
    let mut scripts_found: BTreeMap<String, String> = BTreeMap::new();
    for member in members {
        record_build_scripts(&root, member, &mut scripts_found)?;
    }
    let mut scanned: Vec<String> = Vec::new();
    for member in &packages {
        if exempt.iter().any(|tree| member.directory.starts_with(tree)) {
            scope_violation(report, member, &root);
            continue;
        }
        scanned.push(tracked.relative(&member.directory)?);
        let checks = SourceChecks {
            mode: ScanMode::Tooling,
            platform_cfg: false,
            security_random: randscan::Policy::product(&[]),
            getrandom_names: &[],
            reviewed_strings: applied_strings,
        };
        scope::scan_sources(member, checks, tracked, report)?;
        record_build_scripts(&root, member, &mut scripts_found)?;
    }
    scope::scan_loose_files(
        tracked,
        TOOLS_DIRECTORY,
        &scanned,
        applied_strings,
        (TOOLING_LABEL, report),
    )?;
    if guard_present {
        pin_problems(
            report,
            (&scripts_found, &locks_found),
            reviewed_locks,
            reviewed_strings,
        );
    }
    Ok(read)
}

/// The digest of every tooling lock by workspace-relative path; a lock that holds a forbidden package
/// is reported on the way.
fn read_locks(
    root: &Path,
    lockfiles: &[PathBuf],
    report: &mut Report,
) -> Result<BTreeMap<String, String>, Error> {
    let mut found = BTreeMap::new();
    for path in lockfiles {
        let bytes =
            std::fs::read(path).map_err(|source| Error::io(FileAction::Read, path, source))?;
        let shown_path = shown(root, path);
        for name in locks::forbidden_packages(&String::from_utf8_lossy(&bytes)) {
            report.push(
                Rule::ClippyCfg,
                TOOLING_LABEL,
                format!("{shown_path}: the lock holds `{name}`, which can join identifiers or tell the toolchains apart and so spell a cfg predicate no text names; no tooling workspace may depend on it"),
            );
        }
        found.insert(shown_path, scripts::hex_digest(&bytes));
    }
    Ok(found)
}

/// Reports what is wrong between the repository-wide tables (reviewed build scripts, tooling locks and
/// string files) and what the walk found: `found` is the digests of the build scripts and of the
/// tooling locks.
fn pin_problems(
    report: &mut Report,
    found: (&BTreeMap<String, String>, &BTreeMap<String, String>),
    reviewed_locks: &[locks::ReviewedLock],
    reviewed_strings: &[atomstrings::ReviewedStrings],
) {
    let (scripts_found, locks_found) = found;
    for problem in scripts::problems(scripts::REVIEWED_BUILD_SCRIPTS, scripts_found) {
        report.push(Rule::ClippyCfg, TOOLING_LABEL, problem);
    }
    for problem in locks::problems(reviewed_locks, locks_found) {
        report.push(Rule::ClippyCfg, TOOLING_LABEL, problem);
    }
    for row in atomstrings::duplicate_rows(reviewed_strings) {
        report.push(
            Rule::ClippyCfg,
            TOOLING_LABEL,
            format!("{row}: two rows of REVIEWED_ATOM_STRINGS (tools/guards/src/clippycfg/atomstrings.rs) name this file; remove one"),
        );
    }
    let used = report.approvals_used.clone();
    for row in atomstrings::stale_rows(reviewed_strings, &used) {
        report.push(
            Rule::ClippyCfg,
            TOOLING_LABEL,
            format!("{row}: a row of REVIEWED_ATOM_STRINGS (tools/guards/src/clippycfg/atomstrings.rs) names a file the run did not scan; remove the row"),
        );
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

/// Reports a row of the feature-gate allowlist whose file is gone or no longer enables a gate of the row.
fn stale_gate_rows(root: &Path, report: &mut Report) -> Result<(), Error> {
    for (path, gates) in super::ALLOWED_FEATURE_GATES {
        let file = root.join(path);
        let declared = if file.is_file() {
            super::declared_gates(&read_text(&file)?)
        } else {
            Vec::new()
        };
        for gate in *gates {
            if !declared.iter().any(|name| name == gate) {
                report.push(
                    Rule::ClippyCfg,
                    TOOLING_LABEL,
                    format!("{path}: a row of ALLOWED_FEATURE_GATES (tools/guards/src/clippycfg/features.rs) names the gate `{gate}`, which the file no longer enables; remove the row"),
                );
            }
        }
    }
    Ok(())
}

/// The distinct packages over every workspace the metadata describes, by crate directory.
fn unique_packages(metadata: &[serde_json::Value]) -> Result<Vec<Member<'_>>, Error> {
    let mut seen = BTreeSet::new();
    let mut packages = Vec::new();
    for value in metadata {
        for member in metadata::members(value)? {
            if seen.insert(member.directory.clone()) {
                packages.push(member);
            }
        }
    }
    Ok(packages)
}

fn scope_violation(report: &mut Report, member: &Member<'_>, root: &Path) {
    report.push(
        Rule::ClippyCfg,
        member.name,
        format!(
            "{}: a package of a tooling workspace lies in an exempt fixture tree: those trees are not scanned because nothing compiles them, so a compiled package must not live there",
            shown(root, &member.directory)
        ),
    );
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
        found.insert(shown(root, &path), scripts::hex_digest(&bytes));
    }
    Ok(())
}

fn push_all(report: &mut Report, file: &str, findings: &[Finding]) {
    for finding in findings {
        report.push(
            Rule::ClippyCfg,
            TOOLING_LABEL,
            format!("{file}:{}: {}", finding.line, finding.detail),
        );
    }
}

fn shown(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn read_text(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::io(FileAction::Read, path, source))
}

/// Collects the manifests, cargo config files and risky symbolic links under `directory`, outside
/// the exempt trees. A `target` directory is skipped only at a crate root (next to a manifest).
fn walk(directory: &Path, exempt: &[PathBuf], tree: &mut Tree) -> Result<(), Error> {
    let at_crate_root = directory.join("Cargo.toml").is_file();
    let entries = std::fs::read_dir(directory)
        .map_err(|source| Error::io(FileAction::List, directory, source))?;
    for entry in entries {
        let entry = entry.map_err(|source| Error::io(FileAction::List, directory, source))?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let file_type = entry
            .file_type()
            .map_err(|source| Error::io(FileAction::Inspect, &path, source))?;
        if file_type.is_symlink() {
            if holds_rust(&path, 0) {
                tree.symlinks.push(path);
            }
        } else if file_type.is_dir() {
            let skip = (name == "target" && at_crate_root) || exempt.contains(&resolve(&path));
            if !skip {
                walk(&path, exempt, tree)?;
            }
        } else if name == "Cargo.toml" {
            tree.manifests.push(path);
        } else if name == "Cargo.lock" {
            tree.lockfiles.push(path);
        } else if matches!(name.as_str(), "config" | "config.toml")
            && directory
                .file_name()
                .is_some_and(|parent| parent == ".cargo")
        {
            tree.configs.push(path);
        }
    }
    Ok(())
}

/// True when `path`, which is a symbolic link, resolves to a Rust file, a manifest, or a directory
/// that holds one (a link below it counts, and so does a tree deeper than the walk reads).
fn holds_rust(path: &Path, depth: usize) -> bool {
    const MAX_DEPTH: usize = 12;
    let Ok(metadata) = std::fs::metadata(path) else {
        // A dangling link leads nowhere cargo can compile.
        return false;
    };
    if metadata.is_file() {
        return path.extension().is_some_and(|extension| extension == "rs")
            || path.file_name().is_some_and(|name| name == "Cargo.toml");
    }
    if depth >= MAX_DEPTH {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return true;
    };
    entries.flatten().any(|entry| {
        let nested = entry.path();
        let is_link = entry.file_type().is_ok_and(|kind| kind.is_symlink());
        holds_rust(&nested, depth + 1) || (is_link && nested.is_dir())
    })
}
