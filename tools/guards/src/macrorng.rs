// SPDX-License-Identifier: AGPL-3.0-only
//! [`Rule::MacroRng`] (ADR 0013 section 3.8 rule 8): no procedural
//! macro package that has `rand_core` in its own dependency closure may be in
//! the resolved closure of a workspace member, unless it is listed in
//! [`APPROVED_MACRO_PACKAGES`].
//!
//! # Why
//!
//! The generator-trait scan ([`crate::rngimpl`]) reads the sources of the
//! workspace members and nothing else. A macro, derive or attribute from a
//! dependency expands to code the scan never sees, so
//! `#[derive(DeriveGenerator)]` can write `impl rand_core::RngCore for W`
//! (a generator the operating-system-only draw path of ADR 0013 section 3.1
//! rules out) without a line of it in any member. A macro that writes such an
//! `impl` has to name the trait, and the way a crate reaches the trait is
//! through `rand_core` in its own manifest, so the lock shows it as a package
//! whose closure holds `rand_core`.
//!
//! # What is checked
//!
//! From `Cargo.lock`, which is the resolved graph (see [`crate::closure`]):
//! 1. the packages that reach a package named `rand_core` (any version, and
//!    `rand-core` and `rand_core_*` lookalikes), through any number of
//!    dependency entries of any kind, target-specific ones included (the lock
//!    does not tell which are active; a rare false positive is listed with
//!    its reason, see below). A package whose own name looks like `rand_core`
//!    is checked like any other: it is a finding when a dependency entry of it
//!    leads to a `rand_core` package, and the name alone buys no exemption;
//! 2. of those, the ones inside the closure of some workspace member (every
//!    member is walked on its own and the walk never enters another member);
//! 3. of those, the procedural-macro packages: a package with a target of kind
//!    `proc-macro` in `cargo metadata` ([`crate::packagekinds`]). The lock
//!    alone cannot say, so the kinds are asked only about the packages of
//!    step 2: a workspace with none runs no cargo.
//!
//! Each one not listed is reported, once per member that reaches it, with the
//! path from the member to the macro and from the macro to `rand_core`. A
//! package the metadata does not list is an error, never a non-macro.
//!
//! # The approved list
//!
//! [`APPROVED_MACRO_PACKAGES`] names a package and an exact version, with a
//! reason and the source of the claim. A new version of an approved package is
//! unlisted until someone reads it again. `tests/macro_rng.rs` fails when an
//! entry is no longer used by the real workspace, so the list cannot go stale,
//! and the real run of `just guards` fails when a macro is not on it.
//!
//! # Limits (also in ADR 0013 section 3.8 rule 8)
//!
//! - A `macro_rules!` crate (a declarative macro exported by a dependency) is
//!   an ordinary library package: the lock and the metadata do not tell it
//!   apart. It is open here, exactly as the dependency `rand_core` itself is
//!   (a library may legitimately depend on it).
//! - A procedural macro that spells the trait without depending on
//!   `rand_core`, relying on a `rand` or `rand_core` that the caller names, is
//!   not caught here. The caller then has to name the generator crate in its
//!   own manifest. No member but `pigeon-crypto` names `rand` or `rand_core`
//!   (the `deny.toml` rows), so this holds only for `pigeon-crypto`'s `rand`
//!   0.9, and a new procedural-macro package in `Cargo.lock` stays a review
//!   item.
//! - Only the dependency closure is read, not what a listed macro generates.

use crate::closure::Graph;
use crate::deps::read_lock;
use crate::error::Error;
use crate::lockfile::LockedPackage;
use crate::metadata::Member;
use crate::packagekinds::{DependencyMetadata, PackageKinds};
use crate::report::{Report, Rule};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

/// A procedural-macro package that reaches `rand_core` and is known not to
/// write a generator implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovedMacroPackage {
    /// The package name in `Cargo.lock`.
    pub package: &'static str,
    /// The exact version; another version is not approved.
    pub version: &'static str,
    /// Why the macro is safe: what it generates, and why `rand_core` is in
    /// its closure.
    pub reason: &'static str,
    /// Where the claim can be checked.
    pub source: &'static str,
}

/// Every procedural-macro package of the real workspace that has `rand_core`
/// in its closure. Starts with what the lock holds today; an addition is
/// a security review point.
pub const APPROVED_MACRO_PACKAGES: &[ApprovedMacroPackage] = &[
    ApprovedMacroPackage {
        package: "hax-lib-macros",
        version: "0.3.7",
        reason: "attaches hax verification annotations to items and writes no generator impl; \
                 rand_core is reachable only through its `cfg(hax)` target dependencies \
                 (hax-lib-macros-types -> uuid -> getrandom), and no build of this workspace sets `--cfg hax`",
        source: "Cargo.lock; registry source hax-lib-macros-0.3.7/Cargo.toml, \
                 [target.\"cfg(hax)\".dependencies.hax-lib-macros-types], and src/ (no rand_core name); \
                 used through hax-lib by the libcrux crates of libsignal",
    },
    ApprovedMacroPackage {
        package: "phf_macros",
        version: "0.10.0",
        reason: "phf_map!, phf_set!, phf_ordered_map! and phf_ordered_set! write a static phf::Map, Set, \
                 OrderedMap or OrderedSet literal (key, value and displacement tuples) and no impl; \
                 rand_core is reachable only through phf_generator -> rand 0.8.8, which computes the \
                 displacements at expansion time from SmallRng::seed_from_u64(FIXED_SEED); reached only \
                 through cssparser below kuchikiki, a dependency of the crates.io wry 0.53.5 for \
                 target_os = \"android\" (ADR 0004 section 6 item 6)",
        source: "Cargo.lock; registry source phf_macros-0.10.0/src/lib.rs (the quote! blocks of the four \
                 macros; no rand or Rng name), phf_generator-0.10.0/src/lib.rs (FIXED_SEED) and \
                 wry-0.53.5/Cargo.toml [target.'cfg(target_os = \"android\")'.dependencies.kuchiki]",
    },
];

/// The approved entry for `package` `version`, if any.
fn approved(package: &str, version: &str) -> Option<&'static ApprovedMacroPackage> {
    APPROVED_MACRO_PACKAGES
        .iter()
        .find(|entry| entry.package == package && entry.version == version)
}

/// The key a used approval is recorded under in
/// [`Report::approvals_used`].
#[must_use]
pub fn approval_key(entry: &ApprovedMacroPackage) -> String {
    format!("macro-rng: {} {}", entry.package, entry.version)
}

/// Whether `name` is the `rand_core` package or a lookalike of it: the name
/// with `-` read as `_` is `rand_core` or starts with `rand_core_`. A git or
/// path package can carry a name crates.io would refuse (`rand-core`).
fn is_rand_core(name: &str) -> bool {
    let name = name.replace('-', "_");
    name == "rand_core" || name.starts_with("rand_core_")
}

/// For each package, whether `rand_core` is reachable from it (itself
/// included), by a walk over the reversed edges.
fn reaches_rand_core(graph: &Graph<'_>) -> Vec<bool> {
    let count = graph.packages.len();
    let mut reverse: Vec<Vec<usize>> = vec![Vec::new(); count];
    for (from, targets) in graph.edges().iter().enumerate() {
        for &to in targets {
            reverse[to].push(from);
        }
    }
    let mut reaches = vec![false; count];
    let mut queue = VecDeque::new();
    for (index, package) in graph.packages.iter().enumerate() {
        if is_rand_core(&package.name) {
            reaches[index] = true;
            queue.push_back(index);
        }
    }
    while let Some(index) = queue.pop_front() {
        for &from in &reverse[index] {
            if !reaches[from] {
                reaches[from] = true;
                queue.push_back(from);
            }
        }
    }
    reaches
}

/// The packages reachable from `start`, each with the package it was first
/// reached from. Workspace members other than `start` are not entered.
fn reachable_from(graph: &Graph<'_>, start: usize) -> BTreeMap<usize, Option<usize>> {
    let mut parents = BTreeMap::from([(start, None)]);
    let mut queue = VecDeque::from([start]);
    while let Some(index) = queue.pop_front() {
        for &next in &graph.edges()[index] {
            if graph.is_member(next) || parents.contains_key(&next) {
                continue;
            }
            parents.insert(next, Some(index));
            queue.push_back(next);
        }
    }
    parents
}

/// The package names from the start of the walk to `target`.
fn path_to(
    graph: &Graph<'_>,
    parents: &BTreeMap<usize, Option<usize>>,
    target: usize,
) -> Vec<String> {
    let mut path = vec![graph.packages[target].name.clone()];
    let mut current = target;
    while let Some(Some(parent)) = parents.get(&current) {
        path.push(graph.packages[*parent].name.clone());
        current = *parent;
    }
    path.reverse();
    path
}

/// Whether `package` has `rand_core` in its own dependency closure, which
/// means at least one dependency entry of it leads to a `rand_core` package.
/// A package that only *is named* like `rand_core` does not count: a macro
/// called `rand_core_derive` is checked exactly like `evil-derive` (the name
/// is not a safe harbour), while a `rand_core_derive` with no
/// dependency below it has nothing to name the trait with.
fn reaches_beyond_itself(graph: &Graph<'_>, reaches: &[bool], package: usize) -> bool {
    graph.edges()[package]
        .iter()
        .any(|&dependency| reaches[dependency])
}

/// A package of the closure of a member that reaches `rand_core`.
struct Candidate {
    /// Index in [`Graph::packages`].
    package: usize,
    /// The member that reaches it, and the path from there.
    member: String,
    member_path: Vec<String>,
}

/// Every package that reaches `rand_core` inside a member's closure. The
/// `rand_core` packages are not left out by name: a procedural macro named
/// like one must be checked, and the real `rand_core` is a library, which the
/// kind check skips.
fn candidates(graph: &Graph<'_>, members: &[Member<'_>], reaches: &[bool]) -> Vec<Candidate> {
    let mut found = Vec::new();
    for member in members {
        let Some(start) = graph.local_index(member.name) else {
            continue;
        };
        let parents = reachable_from(graph, start);
        for &package in parents.keys() {
            if package != start && reaches_beyond_itself(graph, reaches, package) {
                found.push(Candidate {
                    package,
                    member: member.name.to_owned(),
                    member_path: path_to(graph, &parents, package),
                });
            }
        }
    }
    found
}

/// Runs the rule over every member, reading the lock of `workspace_root`.
///
/// # Errors
/// If the lock cannot be read, a package that reaches `rand_core` is not in
/// the metadata, or the metadata cannot be obtained.
pub(crate) fn check(
    workspace_root: &Path,
    members: &[Member<'_>],
    source: &DependencyMetadata,
    report: &mut Report,
) -> Result<(), Error> {
    let locked = read_lock(workspace_root)?;
    check_packages(workspace_root, &locked, members, source, report)
}

/// [`check`] over the packages of an already-read lock.
fn check_packages(
    workspace_root: &Path,
    locked: &[LockedPackage],
    members: &[Member<'_>],
    source: &DependencyMetadata,
    report: &mut Report,
) -> Result<(), Error> {
    let graph = Graph::build(workspace_root, locked, members)?;
    let reaches = reaches_rand_core(&graph);
    let found = candidates(&graph, members, &reaches);
    let distinct: BTreeSet<usize> = found.iter().map(|candidate| candidate.package).collect();
    report.macro_candidates_checked += distinct.len();
    if distinct.is_empty() {
        return Ok(());
    }
    let kinds = PackageKinds::load(source, &workspace_root.join("Cargo.toml"))?;
    for candidate in &found {
        let package = graph.packages[candidate.package];
        if !kinds.is_proc_macro(&package.name, &package.version)? {
            continue;
        }
        if let Some(entry) = approved(&package.name, &package.version) {
            report.approvals_used.insert(approval_key(entry));
            continue;
        }
        let parents = reachable_from(&graph, candidate.package);
        let rand_core = parents
            .keys()
            .copied()
            .find(|&index| index != candidate.package && is_rand_core(&graph.packages[index].name))
            .map(|index| path_to(&graph, &parents, index).join(" -> "))
            .unwrap_or_default();
        report.push(
            Rule::MacroRng,
            &candidate.member,
            format!(
                "Cargo.lock: procedural-macro package {} {} has rand_core in its dependency closure ({rand_core}) and is reached from here ({}); a macro can write an impl of a generator trait that the source scan never sees (ADR 0013 section 3.8 rule 8): review the package, then list it in APPROVED_MACRO_PACKAGES (tools/guards/src/macrorng.rs) with a reason and a source",
                package.name,
                package.version,
                candidate.member_path.join(" -> ")
            ),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
