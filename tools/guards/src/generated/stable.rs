// SPDX-License-Identifier: AGPL-3.0-only
//! The docker-free half of the generated blocks, run by `just guards` on the
//! stable toolchain. It cannot regenerate (that needs the pinned nightly:
//! `just clippy-sets-check`), so it pins what a regeneration read:
//!
//! - the block is generated and its checksum matches (accidental edits);
//! - package and version are in the PS-748 pin table and in `Cargo.lock`, and
//!   for each package the locked versions equal the versions the blocks cover
//!   (a new locked `rand_core` without a block fails: condition C1);
//! - each member's locked closure equals the one recorded at generation, so a
//!   new crate that could add an `impl Update` or `impl RngCore` fails (C1);
//! - the nightly date is the pin of `tools/refactor/Dockerfile`, and `std`
//!   blocks name the toolchain of `rust-toolchain.toml` (the stability bound).
//!
//! - the closed inventory of [`super::inventory`]: a block or closure table
//!   that is missing, extra or edited fails, and so does an applied block
//!   whose package has an unread dependent ([`super::dependents`]).
//!
//! Staged blocks (`applies-to = "none"`) are counted apart and never as
//! coverage (C8).

use super::block::{Applies, Block, Closure, Table};
use super::dependents;
use super::inventory::Inventory;
use super::stamp;
use super::triples;
use crate::clippybans::{LIST_PATH, closure_of};
use crate::closure::Graph;
use crate::lockfile::{LockedPackage, PinRow};
use std::collections::{BTreeMap, BTreeSet};

mod blocks;
use blocks::block_problems;

/// The files the check reads besides the list and the lock.
pub struct Files<'a> {
    /// `rust-toolchain.toml`.
    pub toolchain: &'a str,
    /// `tools/refactor/Dockerfile`.
    pub dockerfile: &'a str,
    /// What the inputs stamp is recomputed from (condition C2).
    pub stamp: stamp::Sources<'a>,
}

/// What the check found.
#[derive(Debug, Default)]
pub struct Outcome {
    /// One line per problem.
    pub problems: Vec<String>,
    /// Blocks that ban nothing yet.
    pub staged: usize,
    /// Blocks that reach the members.
    pub applied: usize,
}

/// The `channel` of `rust-toolchain.toml`.
///
/// # Errors
/// If the file has no `channel = "x.y.z"` line.
pub fn channel(toolchain: &str) -> Result<String, String> {
    toolchain
        .lines()
        .filter_map(|line| line.trim().strip_prefix("channel"))
        .filter_map(|rest| rest.trim().strip_prefix('='))
        .map(|value| value.trim().trim_matches('"').to_owned())
        .next()
        .ok_or_else(|| "rust-toolchain.toml has no channel line".to_owned())
}

/// The nightly date (`2026-10-01`) pinned by `ARG NIGHTLY=nightly-<date>` of
/// the refactor `Dockerfile`.
///
/// # Errors
/// If the file has no such line.
pub fn nightly_pin(dockerfile: &str) -> Result<String, String> {
    dockerfile
        .lines()
        .filter_map(|line| line.trim().strip_prefix("ARG NIGHTLY=nightly-"))
        .map(|date| date.trim().to_owned())
        .next()
        .ok_or_else(|| {
            "tools/refactor/Dockerfile has no `ARG NIGHTLY=nightly-<date>` line".to_owned()
        })
}

/// `name version source` for each locked package in the closure of the
/// closure table's documentation package, sorted; the package itself is included.
///
/// # Errors
/// If the package is not locked at that version.
pub(crate) fn closure_lines(graph: &Graph<'_>, closure: &Closure) -> Result<Vec<String>, String> {
    let (name, version) = (&closure.docs_package, &closure.docs_version);
    let start = graph
        .packages
        .iter()
        .position(|package| &package.name == name && &package.version == version)
        .ok_or_else(|| format!("`{name}` {version} is not locked"))?;
    let mut lines: Vec<String> = closure_of(graph, start)
        .into_iter()
        .map(|index| dependents::lock_line(graph.packages[index]))
        .collect();
    lines.sort();
    Ok(lines)
}

fn at(line: usize) -> String {
    format!("{LIST_PATH}:{line}")
}

fn package_problems(
    blocks: &[&Block],
    locked: &[LockedPackage],
    pins: &[PinRow],
    out: &mut Vec<String>,
) {
    let mut covered: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for block in blocks.iter().filter(|block| block.spec.package != "std") {
        covered
            .entry(&block.spec.package)
            .or_default()
            .insert(&block.spec.version);
        let label = format!("{}: block `{}`", at(block.line), block.spec.id);
        let versions: Vec<&str> = locked
            .iter()
            .filter(|package| package.name == block.spec.package)
            .map(|package| package.version.as_str())
            .collect();
        if !versions.contains(&block.spec.version.as_str()) {
            out.push(format!(
                "{label}: `{}` {} is not locked (locked: {}); regenerate for the new version",
                block.spec.package,
                block.spec.version,
                versions.join(", ")
            ));
        }
        match pins.iter().find(|row| row.package == block.spec.package) {
            Some(row) if row.versions.contains(&block.spec.version.as_str()) => {}
            _ => out.push(format!("{label}: `{}` {} is not in the reviewed pin table (tools/guards/src/lockfile/pins.rs)", block.spec.package, block.spec.version)),
        }
    }
    for (package, versions) in covered {
        let locked_versions: BTreeSet<&str> = locked
            .iter()
            .filter(|found| found.name == package)
            .map(|found| found.version.as_str())
            .collect();
        if locked_versions != versions {
            out.push(format!("{LIST_PATH}: `{package}` is locked at [{}] but the generated blocks cover [{}]: a locked version without a block is callable unread (condition C1)",
                locked_versions.iter().copied().collect::<Vec<_>>().join(", "),
                versions.iter().copied().collect::<Vec<_>>().join(", ")));
        }
    }
}

fn closure_problems(
    closures: &[&Closure],
    blocks: &[&Block],
    graph: &Graph<'_>,
    out: &mut Vec<String>,
) {
    for block in blocks.iter().filter(|block| block.spec.member != "none") {
        if !closures
            .iter()
            .any(|closure| closure.member == block.spec.member)
        {
            out.push(format!(
                "{}: block `{}` reads member `{}`, which has no [[generated-closure]] table",
                at(block.line),
                block.spec.id,
                block.spec.member
            ));
        }
    }
    for closure in closures {
        let label = format!("{}: closure of `{}`", at(closure.line), closure.member);
        let (Some(recorded), Ok(now)) = (&closure.crates, closure_lines(graph, closure)) else {
            out.push(format!(
                "{label}: not generated, or `{}` {} is not locked; run just clippy-sets-regenerate",
                closure.docs_package, closure.docs_version
            ));
            continue;
        };
        for added in now.iter().filter(|line| !recorded.contains(line)) {
            out.push(format!("{label}: `{added}` is locked now but was not read by the generator; regenerate (a new crate may implement a listed trait)"));
        }
        for gone in recorded.iter().filter(|line| !now.contains(line)) {
            out.push(format!("{label}: `{gone}` was read by the generator but is no longer locked as recorded; regenerate"));
        }
        dependent_problems(closure, graph, &label, out);
    }
    let mut members = BTreeSet::new();
    for closure in closures {
        if !members.insert(closure.member.as_str()) {
            out.push(format!(
                "{}: closure table of `{}` is used twice",
                at(closure.line),
                closure.member
            ));
        }
    }
}

/// The recorded `dependents` of a closure table against the lock, and its
/// `unread` list against both. A closure of a workspace member read from the
/// readers store has no dependents; its unread crates are among its own.
fn dependent_problems(closure: &Closure, graph: &Graph<'_>, label: &str, out: &mut Vec<String>) {
    let from_readers = closure.store.as_deref() == Some("readers");
    let now = if from_readers {
        Ok(Vec::new())
    } else {
        dependents::of_package(graph, closure)
    };
    let Ok(now) = now else {
        return;
    };
    let Some(recorded) = &closure.dependents else {
        out.push(format!(
            "{label}: no `dependents` list: the crates that could add a method to its items are not recorded; run just clippy-sets-regenerate"
        ));
        return;
    };
    for added in now.iter().filter(|line| !recorded.contains(line)) {
        out.push(format!("{label}: `{added}` depends on `{}` now but is not in `dependents`; regenerate (an unread crate may add a method to a listed type)", closure.docs_package));
    }
    for gone in recorded.iter().filter(|line| !now.contains(line)) {
        out.push(format!(
            "{label}: `{gone}` is in `dependents` but no longer depends on `{}`; regenerate",
            closure.docs_package
        ));
    }
    let candidates: Vec<&String> = if from_readers {
        closure
            .crates
            .iter()
            .flatten()
            .filter(|line| !line.ends_with(" path"))
            .collect()
    } else {
        recorded.iter().collect()
    };
    let Some(unread) = &closure.unread else {
        out.push(format!(
            "{label}: no `unread` list: which crates the generator could not read is not recorded; run just clippy-sets-regenerate"
        ));
        return;
    };
    for line in unread.iter().filter(|line| !candidates.contains(line)) {
        out.push(format!(
            "{label}: `unread` lists `{line}`, which is neither a dependent nor a crate of the closure; regenerate"
        ));
    }
}

fn reach_problems(closures: &[&Closure], blocks: &[&Block], out: &mut Vec<String>) {
    for block in blocks {
        let Some(closure) = closures
            .iter()
            .find(|closure| closure.member == block.spec.member)
        else {
            continue;
        };
        let from_readers = closure.store.as_deref() == Some("readers");
        if block.spec.selector.reads_closure() != from_readers {
            out.push(format!(
                "{}: block `{}` ({}) reads the closure table `{}`, which {} (the selectors `returning` and `taking-bound` read a closure table with `store = \"readers\"`, the others one with a documentation package)",
                at(block.line),
                block.spec.id,
                block.spec.selector.name(),
                closure.member,
                if from_readers { "is a member closure" } else { "is a package closure" }
            ));
        }
    }
}

/// All stable-side problems of the generated tables in `tables`.
#[must_use]
pub(crate) fn check(
    tables: &[Table],
    locked: &[LockedPackage],
    pins: &[PinRow],
    inventory: &Inventory,
    graph: &Graph<'_>,
    files: &Files<'_>,
) -> Outcome {
    let mut outcome = Outcome::default();
    let blocks: Vec<&Block> = tables
        .iter()
        .filter_map(|table| {
            if let Table::Block(block) = table {
                Some(&**block)
            } else {
                None
            }
        })
        .collect();
    let closures: Vec<&Closure> = tables
        .iter()
        .filter_map(|table| {
            if let Table::Closure(closure) = table {
                Some(closure)
            } else {
                None
            }
        })
        .collect();
    if tables.is_empty() && inventory.blocks.is_empty() && inventory.closures.is_empty() {
        return outcome;
    }
    let nightly = match nightly_pin(files.dockerfile) {
        Ok(date) => date,
        Err(problem) => {
            outcome.problems.push(problem);
            String::new()
        }
    };
    for triple in triples::MATRIX {
        if !files.dockerfile.contains(&format!("--target {triple}")) {
            outcome.problems.push(format!("tools/refactor/Dockerfile does not install the rust-std of `{triple}`: the per-triple documents of the matrix (C3) have no source"));
        }
    }
    if !files.dockerfile.contains("rust-docs-json") {
        outcome.problems.push("tools/refactor/Dockerfile does not install the rust-docs-json component, so the std blocks have no source".to_owned());
    }
    let mut ids = BTreeSet::new();
    for block in &blocks {
        if !ids.insert(block.spec.id.as_str()) {
            outcome.problems.push(format!(
                "{}: block id `{}` is used twice",
                at(block.line),
                block.spec.id
            ));
        }
        block_problems(block, files, &nightly, &mut outcome.problems);
        match block.spec.applies {
            Applies::None => outcome.staged += 1,
            Applies::All => outcome.applied += 1,
        }
    }
    package_problems(&blocks, locked, pins, &mut outcome.problems);
    closure_problems(&closures, &blocks, graph, &mut outcome.problems);
    reach_problems(&closures, &blocks, &mut outcome.problems);
    outcome
        .problems
        .extend(inventory.problems(&blocks, &closures));
    let std_unread: Vec<String> = tables
        .iter()
        .find_map(|table| match table {
            Table::Stamp(stamp) => stamp
                .fields
                .as_ref()
                .map(|fields| fields.std_unread.clone()),
            _ => None,
        })
        .unwrap_or_default();
    outcome
        .problems
        .extend(inventory.std_unread_problem(&std_unread));
    dependents::gate_problems(
        &blocks,
        &closures,
        &std_unread,
        inventory,
        &mut outcome.problems,
    );
    outcome
        .problems
        .extend(stamp::check(tables, graph, &files.stamp));
    outcome
}

/// [`check`] on texts: the list, `Cargo.lock`, `rust-toolchain.toml`, the
/// refactor `Dockerfile` and the stamp sources, against the reviewed pin table. Used by the tests
/// that mutate a copy of the real files.
///
/// # Errors
/// If the list or the lock does not read.
pub fn check_text(
    list: &str,
    lock: &str,
    toolchain: &str,
    dockerfile: &str,
    stamp: stamp::Sources<'_>,
) -> Result<Outcome, String> {
    let list = crate::clippybans::parse_list(list)
        .map_err(|problem| format!("{}: {}", problem.line, problem.reason))?;
    let packages = crate::lockfile::packages(lock)
        .map_err(|problem| format!("Cargo.lock:{}: {}", problem.line, problem.reason))?;
    let graph = Graph::build(std::path::Path::new("Cargo.lock"), &packages, &[])
        .map_err(|error| error.to_string())?;
    Ok(check(
        &list.tables,
        &packages,
        crate::lockfile::REVIEWED_PINS,
        &Inventory::committed()?,
        &graph,
        &Files {
            toolchain,
            dockerfile,
            stamp,
        },
    ))
}
