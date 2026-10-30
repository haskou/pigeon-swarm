// SPDX-License-Identifier: AGPL-3.0-only
//! The crates the generator does not read, and the gate that keeps a block
//! with unread crates from being applied (SL-R-PS771 items 2 and 4).
//!
//! A block lists the methods of a type or trait X. By the orphan rule a
//! method of a foreign trait can reach X from exactly two places: the
//! crate that defines X (read), or a crate that defines the trait and
//! mentions X: an extension trait `trait Ext { fn open_x() }` with
//! `impl Ext for File`, or a blanket impl over a trait of the package. The
//! second kind needs X's package in its dependency closure, so it is a
//! *dependent* of the package: `rand_core` 0.10.1 has 96 of them in the
//! lock, `digest` 0.11 35, `tokio` 25. For a `std` block there is no package:
//! every locked registry or git crate is a candidate. Workspace members are
//! not listed: their own source is linted by the very bans being generated.
//!
//! The documents the generator reads hold the closure of the documentation
//! package, never its dependents, so this list is the unread part, recorded
//! per closure table (`dependents`) and for `std` in the stamp
//! (`std-dependents`) and recomputed from `Cargo.lock` on the stable side.
//! A block with `applies-to = "all"` bans the listed methods in every member:
//! while a dependent is unread the ban would give the impression that the
//! items are closed, so the stable rule refuses to apply it. The way out is
//! the generator reading the dependents (the readers store, PS-793, which
//! leaves only the crates that cannot be built on a triple where cargo
//! builds them) or a reviewed row of [`super::inventory::Inventory::unread`].
//!
//! The same gate covers the platform modules of `std::os` that the host
//! sysroot JSON does not show (`std::os::android`, `macos`, `ios`): a
//! block records them in `unsourced`, and an applied block with one that no
//! reviewed row accepts is refused.

use super::block::{Applies, Block, Closure};
use super::inventory::Inventory;
use crate::clippybans::LIST_PATH;
use crate::closure::Graph;
use crate::lockfile::LockedPackage;
use std::collections::BTreeSet;

/// `name version source`, the line of a package in the closure tables.
pub(crate) fn lock_line(package: &LockedPackage) -> String {
    let source = match package.source.as_deref() {
        None => "path",
        Some(source) if source == crate::rules::CRATES_IO_SOURCE => "crates.io",
        Some(source) => source,
    };
    format!("{} {} {source}", package.name, package.version)
}

/// The locked registry and git crates whose closure holds the documentation
/// package of `closure`, as `name version source` lines, sorted.
///
/// # Errors
/// If the package is not locked at that version.
pub(crate) fn of_package(graph: &Graph<'_>, closure: &Closure) -> Result<Vec<String>, String> {
    let (name, version) = (&closure.docs_package, &closure.docs_version);
    let start = graph
        .packages
        .iter()
        .position(|package| &package.name == name && &package.version == version)
        .ok_or_else(|| format!("`{name}` {version} is not locked"))?;
    let mut reverse: Vec<Vec<usize>> = vec![Vec::new(); graph.packages.len()];
    for (from, targets) in graph.edges().iter().enumerate() {
        for &to in targets {
            reverse[to].push(from);
        }
    }
    let mut seen = BTreeSet::from([start]);
    let mut stack = vec![start];
    while let Some(index) = stack.pop() {
        for &next in &reverse[index] {
            if seen.insert(next) {
                stack.push(next);
            }
        }
    }
    let mut lines: Vec<String> = seen
        .into_iter()
        .filter(|&index| index != start && graph.packages[index].source.is_some())
        .map(|index| lock_line(graph.packages[index]))
        .collect();
    lines.sort();
    Ok(lines)
}

/// Every locked registry or git crate: any of them can define an extension
/// trait for a `std` type. Sorted `name version source` lines.
pub(crate) fn of_std(graph: &Graph<'_>) -> Vec<String> {
    let mut lines: Vec<String> = graph
        .packages
        .iter()
        .filter(|package| package.source.is_some())
        .map(|package| lock_line(package))
        .collect();
    lines.sort();
    lines
}

/// `name version` of a `name version source` line.
fn identity(line: &str) -> String {
    line.split(' ').take(2).collect::<Vec<_>>().join(" ")
}

fn sample(items: &[String]) -> String {
    let shown: Vec<&str> = items.iter().take(3).map(String::as_str).collect();
    if items.len() > shown.len() {
        format!(
            "{}, and {} more",
            shown.join(", "),
            items.len() - shown.len()
        )
    } else {
        shown.join(", ")
    }
}

/// The platform modules named by an `unsourced` value (`none` gives none).
fn unsourced_modules(value: &str) -> Vec<&str> {
    value
        .split("; ")
        .filter(|part| *part != "none")
        .filter_map(|part| part.split(' ').next())
        .collect()
}

/// One message for each applied block that still has an unread crate or
/// platform module that no reviewed row accepts. The unread crates are the
/// ones the generator recorded: the readers store holds no document of them
/// on a triple where cargo builds them ([`super::readers`]).
pub(crate) fn gate_problems(
    blocks: &[&Block],
    closures: &[&Closure],
    std_unread: &[String],
    inventory: &Inventory,
    out: &mut Vec<String>,
) {
    for block in blocks.iter().filter(|b| b.spec.applies == Applies::All) {
        let label = format!("{LIST_PATH}:{}: block `{}`", block.line, block.spec.id);
        let (owner, recorded): (&str, Option<&[String]>) = if block.spec.member == "none" {
            ("std", Some(std_unread))
        } else {
            let closure = closures
                .iter()
                .find(|closure| closure.member == block.spec.member);
            (
                block.spec.member.as_str(),
                closure.and_then(|closure| closure.unread.as_deref()),
            )
        };
        match recorded {
            Some(lines) => {
                let open: Vec<String> = lines
                    .iter()
                    .map(|line| identity(line))
                    .filter(|item| !inventory.reviewed_unread(owner, item))
                    .collect();
                if !open.is_empty() {
                    out.push(format!(
                        "{label}: `applies-to = \"all\"` while {} locked crates that could add a method or a signature to its items are unread ({}): the readers store holds no document of them on a triple where cargo builds them. Make them build there, or add a reviewed row for each to the unread list of the inventory",
                        open.len(),
                        sample(&open),
                    ));
                }
            }
            None => out.push(format!(
                "{label}: no `unread` list for `{owner}`: the table is not generated; run just clippy-sets-regenerate"
            )),
        }
        let modules: Vec<String> = block
            .generated
            .iter()
            .flat_map(|generated| unsourced_modules(&generated.unsourced))
            .filter(|module| !inventory.reviewed_unread("std", module))
            .map(str::to_owned)
            .collect();
        if !modules.is_empty() {
            out.push(format!(
                "{label}: `applies-to = \"all\"` while the sysroot JSON has no source for {}; their extension traits are unread",
                modules.join(", ")
            ));
        }
    }
}

#[cfg(test)]
mod tests;
