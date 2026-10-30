// SPDX-License-Identifier: AGPL-3.0-only
//! [`Rule::ClippyBans`] (PS-748, ADR 0004 "Adding a crate", ADR 0012 section
//! 2.8 condition 10): one shared list of clippy `disallowed-methods` and
//! `disallowed-types` entries (`tools/guards/clippy-bans.toml`) reaches every
//! workspace member through that member's own `clippy.toml`.
//!
//! Clippy reads the nearest `clippy.toml` only, so the rule compares text it
//! can read: for every member, the entries above the crate marker must be
//! exactly the list entries whose package (and version prefix) is in the
//! member's resolved closure in `Cargo.lock`, in list order, with the list's
//! reason. The rule fails on
//! - a missing, extra, changed or reordered shared entry;
//! - `allow-invalid` on any entry (it hides a path that names nothing);
//! - a missing `allow-unwrap-in-tests` / `allow-expect-in-tests` root key, a
//!   key it does not know, a missing array or crate marker, an entry that
//!   restates a shared path below the marker;
//! - a member without its own `clippy.toml`, a `.clippy.toml`, a root file
//!   that holds more than the two root keys, a `CLIPPY_CONF_DIR` named anywhere
//!   the closed text scan of `member/conf_dir.rs` looks (it would point clippy at
//!   another file);
//! - a list entry that is a type alias (kind `type-alias`), whose first segment
//!   is a Cargo rename key, or whose package is not in `Cargo.lock`;
//! - a locked version of a pinned package that differs from the reviewed pin
//!   table ([`crate::lockfile::REVIEWED_PINS`]), so a bump fails until the set
//!   of entries that package carries is read again.
//!
//! What the text cannot show is whether clippy resolves a path: that is
//! `tools/guards/tests/clippy_bans.rs`, which runs clippy on the fixture
//! workspace (every entry reported exactly once) and on the real workspace
//! (every "does not refer to a reachable ..." warning must be an expected
//! `[[unreachable]]` row, because `-D warnings` exits 0 on it).
//!
//! The rule runs on a workspace that holds the guard tool itself
//! (`tools/guards/Cargo.toml`), that is, on this repository; the hand-written
//! fixture workspaces of the other rules have no ban list.

mod config;
mod diagnostics;
mod list;
mod member;

pub use config::{
    ARRAY_KEYS, Array, CRATE_MARKER, Config, Entry, parse as parse_config, render_array,
};
pub use diagnostics::{
    ConfigWarning, Hit, Run, coverage_problems, read as read_clippy_json, stale_rows,
    unexpected_warnings,
};
pub use list::{Ban, BanList, ExpectedUnreachable, FormatError, Kind, Lint, parse as parse_list};
pub use member::member_problems;
use member::{conf_dir_scan, member_file, root_file};

use crate::closure::Graph;
use crate::deps::read_lock;
use crate::error::{Error, FileAction};
use crate::generated::inventory::Inventory;
use crate::lockfile::{self, LockedPackage};
use crate::metadata::{Member, array_field, optional_string_field};
use crate::report::{Report, Rule};
use list::STANDARD_PACKAGES;
use std::collections::BTreeSet;
use std::path::Path;

/// The ban list, relative to the workspace root.
pub const LIST_PATH: &str = "tools/guards/clippy-bans.toml";

/// Present in a workspace that holds the guard tool, which is when the rule
/// runs (see the module docs).
const GUARD_MANIFEST: &str = "tools/guards/Cargo.toml";

/// Who a violation about the workspace-level files is reported under.
const WORKSPACE_LABEL: &str = "(workspace)";

/// Runs the rule; returns how many `clippy.toml` files it compared (0 when the
/// workspace holds no guard tool, so a pass is never vacuous in this repository).
///
/// # Errors
/// If the list, the lock or a `clippy.toml` cannot be read.
pub(crate) fn check(
    workspace_root: &Path,
    members: &[Member<'_>],
    report: &mut Report,
) -> Result<usize, Error> {
    let inventory = Inventory::committed().unwrap_or_else(|problem| {
        report.push(
            Rule::ClippyBans,
            WORKSPACE_LABEL,
            format!("the reviewed inventory of the generated tables does not read: {problem}"),
        );
        Inventory::empty()
    });
    check_against(
        workspace_root,
        members,
        lockfile::REVIEWED_PINS,
        &inventory,
        report,
    )
}

/// [`check`] with the pin table given, so a test can use its own.
fn check_against(
    workspace_root: &Path,
    members: &[Member<'_>],
    pins: &[lockfile::PinRow],
    inventory: &Inventory,
    report: &mut Report,
) -> Result<usize, Error> {
    if !workspace_root.join(GUARD_MANIFEST).is_file() {
        return Ok(0);
    }
    let text = read_text(&workspace_root.join(LIST_PATH))?;
    let list = match list::parse(&text) {
        Ok(list) => list,
        Err(problem) => {
            report.push(
                Rule::ClippyBans,
                WORKSPACE_LABEL,
                format!("{LIST_PATH}:{}: {}", problem.line, problem.reason),
            );
            return Ok(0);
        }
    };
    if list.bans.is_empty() {
        report.push(
            Rule::ClippyBans,
            WORKSPACE_LABEL,
            format!("{LIST_PATH}: the list holds no [[ban]] entry, so no member would be checked against anything"),
        );
    }
    let locked = read_lock(workspace_root)?;
    let graph = Graph::build(workspace_root, &locked, members)?;
    list_against_lock(&list, &locked, members, pins, report)?;
    generated_tables(
        workspace_root,
        &list,
        &locked,
        &graph,
        (pins, inventory),
        report,
    )?;
    for message in lockfile::pin_violations(&locked, pins) {
        report.push(
            Rule::ClippyBans,
            WORKSPACE_LABEL,
            format!("Cargo.lock: {message}"),
        );
    }
    let mut compared = root_file(workspace_root, report)?;
    for member in members {
        compared += member_file(workspace_root, member, &list, &graph, report)?;
    }
    conf_dir_scan(workspace_root, report)?;
    Ok(compared)
}

/// The stable-side checks of the generated tables (PS-771), when the list has any.
fn generated_tables(
    workspace_root: &Path,
    list: &BanList,
    locked: &[LockedPackage],
    graph: &Graph<'_>,
    (pins, inventory): (&[lockfile::PinRow], &Inventory),
    report: &mut Report,
) -> Result<(), Error> {
    // A list without generated tables is checked too: the reviewed inventory
    // says which must be there, so deleting them all must fail (SL-R-PS771 item 1).
    if list.tables.is_empty() && inventory.blocks.is_empty() && inventory.closures.is_empty() {
        return Ok(());
    }
    let toolchain = read_text(&workspace_root.join("rust-toolchain.toml"))?;
    let dockerfile = read_text(&workspace_root.join("tools/refactor/Dockerfile"))?;
    let files = crate::generated::stable::Files {
        stamp: crate::generated::stamp::Sources {
            toolchain: &toolchain,
            dockerfile: &dockerfile,
            tool_files: crate::generated::stamp::tool_files(workspace_root),
            metadata: crate::generated::stamp::resolved_metadata(workspace_root),
        },
        toolchain: &toolchain,
        dockerfile: &dockerfile,
    };
    let outcome =
        crate::generated::stable::check(&list.tables, locked, pins, inventory, graph, &files);
    report.generated_blocks_staged = outcome.staged;
    report.generated_blocks_applied = outcome.applied;
    for problem in outcome.problems {
        report.push(Rule::ClippyBans, WORKSPACE_LABEL, problem);
    }
    Ok(())
}

fn read_text(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::io(FileAction::Read, path, source))
}

/// Whether `version` is `prefix` or starts with `prefix.`.
fn version_matches(version: &str, prefix: &str) -> bool {
    version == prefix
        || version
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('.'))
}

fn list_against_lock(
    list: &BanList,
    locked: &[LockedPackage],
    members: &[Member<'_>],
    pins: &[lockfile::PinRow],
    report: &mut Report,
) -> Result<(), Error> {
    let renames = rename_keys(members)?;
    for ban in &list.bans {
        let standard = STANDARD_PACKAGES.contains(&ban.package.as_str());
        let present = standard
            || locked.iter().any(|package| {
                list::normalized(&package.name) == list::normalized(&ban.package)
                    && ban
                        .version
                        .as_deref()
                        .is_none_or(|prefix| version_matches(&package.version, prefix))
            });
        if !present {
            let hint = renames
                .iter()
                .find(|(key, _)| *key == ban.package)
                .map(|(key, owner)| {
                    format!("; `{key}` is a Cargo rename key in {owner}, which clippy ignores without a warning")
                })
                .unwrap_or_default();
            report.push(
                Rule::ClippyBans,
                WORKSPACE_LABEL,
                format!(
                    "{LIST_PATH}:{}: `{}`: package `{}`{} is not in Cargo.lock, so clippy would skip the entry silently{hint}",
                    ban.line,
                    ban.path,
                    ban.package,
                    ban.version.as_ref().map(|v| format!(" {v}")).unwrap_or_default()
                ),
            );
        }
        if ban.pinned && !pins.iter().any(|row| row.package == ban.package) {
            report.push(
                Rule::ClippyBans,
                WORKSPACE_LABEL,
                format!(
                    "{LIST_PATH}:{}: `{}` belongs to a set read from one version of `{}`, which has no row in the reviewed pin table (tools/guards/src/lockfile/pins.rs)",
                    ban.line, ban.path, ban.package
                ),
            );
        }
    }
    Ok(())
}

/// `(rename key, member)` of every dependency renamed in a member manifest.
fn rename_keys<'a>(members: &[Member<'a>]) -> Result<Vec<(&'a str, &'a str)>, Error> {
    let mut found = Vec::new();
    for member in members {
        for dependency in array_field(member.package, "dependencies")? {
            if let Some(rename) = optional_string_field(dependency, "rename")? {
                found.push((rename, member.name));
            }
        }
    }
    Ok(found)
}

/// Indices of the packages in the closure of `start`, workspace members
/// included: clippy loads every crate a member's dependencies load.
pub(crate) fn closure_of(graph: &Graph<'_>, start: usize) -> BTreeSet<usize> {
    let mut seen = BTreeSet::from([start]);
    let mut stack = vec![start];
    while let Some(index) = stack.pop() {
        for &next in &graph.edges()[index] {
            if seen.insert(next) {
                stack.push(next);
            }
        }
    }
    seen
}

/// Whether `ban` reaches a member whose closure holds a package named `name`
/// at `version` (any pair of `packages`).
fn reaches<'a>(ban: &Ban, mut packages: impl Iterator<Item = (&'a str, &'a str)>) -> bool {
    STANDARD_PACKAGES.contains(&ban.package.as_str())
        || packages.any(|(name, version)| {
            list::normalized(name) == list::normalized(&ban.package)
                && ban
                    .version
                    .as_deref()
                    .is_none_or(|prefix| version_matches(version, prefix))
        })
}

/// The `(name, version)` of every package in the resolved closure of the
/// local package `member` in the lock text `lock`, workspace members included
/// (used by the fixture test, which writes one `clippy.toml` per member the
/// way the rule expects).
///
/// # Errors
/// If the lock does not parse, a dependency entry names no package, or no local
/// package is called `member`.
pub fn locked_closure(lock: &str, member: &str) -> Result<Vec<(String, String)>, String> {
    let packages = lockfile::packages(lock)
        .map_err(|problem| format!("Cargo.lock:{}: {}", problem.line, problem.reason))?;
    let graph = Graph::build(Path::new("Cargo.lock"), &packages, &[]).map_err(|e| e.to_string())?;
    let start = graph
        .local_index(member)
        .ok_or_else(|| format!("no local package `{member}` in the lock"))?;
    Ok(closure_of(&graph, start)
        .into_iter()
        .map(|index| {
            (
                graph.packages[index].name.clone(),
                graph.packages[index].version.clone(),
            )
        })
        .collect())
}

/// The entries of `list` that reach a member whose closure holds exactly the
/// `(name, version)` pairs of `packages` (used by the tests and the fixture).
#[must_use]
pub fn entries_reaching<'a>(list: &'a BanList, packages: &[(&str, &str)]) -> Vec<&'a Ban> {
    list.bans
        .iter()
        .filter(|ban| reaches(ban, packages.iter().copied()))
        .collect()
}

#[cfg(test)]
mod tests;
