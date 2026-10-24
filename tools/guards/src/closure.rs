// SPDX-License-Identifier: AGPL-3.0-only
//! The resolved dependency graph of `Cargo.lock` and the walk of one
//! member's closure for [`crate::transitive`] (PS-237, ADR 0004 section 6).
//!
//! The walk starts at the member, never enters a workspace member (each
//! member is walked on its own, and `pigeon-crypto` is the crate allowed to
//! have the toolkits), and reports the first toolkit package on every path
//! with the path that reaches it.
//!
//! An exception excuses a toolkit package only when the path passes through
//! the exception's gateway first. The gateway is the crates.io package that
//! the exception member's own lock entry names (`rusqlite` -> `libsqlite3-sys`
//! -> `openssl-sys`); a git or path package that merely has the same name is
//! not the gateway. A path may pass several gateways at once (two members,
//! one `libp2p`): a package is excused when any entry of a gateway it passed
//! lists it.

use crate::error::Error;
use crate::exceptions::Exception;
use crate::lockfile::LockedPackage;
use crate::metadata::Member;
use crate::report::{Report, Rule};
use crate::rules;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

/// A package plus the entries (indices into the exception list) whose
/// gateway the path to it has passed.
type State = (usize, BTreeSet<usize>);

/// For each state reached, the state it was reached from.
type Parents = BTreeMap<State, Option<State>>;

/// One toolkit package found in a closure.
pub(crate) struct Hit {
    /// Index of the package in [`Graph::packages`].
    pub(crate) package: usize,
    /// The packages from the member to it.
    pub(crate) path: Vec<usize>,
}

/// What the walk of one member found.
pub(crate) struct Walk {
    /// States visited.
    pub(crate) visited: usize,
    /// Toolkit packages not excused by any entry.
    pub(crate) hits: Vec<Hit>,
    /// `(entry index, package name)` of every toolkit package an entry
    /// excused, for every entry that lists it on the path.
    pub(crate) excused: BTreeSet<(usize, String)>,
}

/// The resolved graph of `Cargo.lock`.
pub(crate) struct Graph<'a> {
    pub(crate) packages: Vec<&'a LockedPackage>,
    edges: Vec<Vec<usize>>,
    /// Package indices that are workspace members.
    members: BTreeSet<usize>,
}

impl<'a> Graph<'a> {
    /// The graph of `packages`; every `dependencies` entry must name exactly
    /// one package.
    pub(crate) fn build(
        workspace_root: &Path,
        packages: &'a [LockedPackage],
        members: &[Member<'_>],
    ) -> Result<Self, Error> {
        let packages: Vec<&LockedPackage> = packages.iter().collect();
        let mut edges = Vec::with_capacity(packages.len());
        for package in &packages {
            let mut targets = Vec::new();
            for entry in &package.dependencies {
                targets.push(resolve_entry(workspace_root, &packages, package, entry)?);
            }
            edges.push(targets);
        }
        let members = packages
            .iter()
            .enumerate()
            .filter(|(_, package)| {
                package.source.is_none() && members.iter().any(|m| m.name == package.name)
            })
            .map(|(index, _)| index)
            .collect();
        Ok(Self {
            packages,
            edges,
            members,
        })
    }

    /// Whether some package is named `name`.
    pub(crate) fn contains_name(&self, name: &str) -> bool {
        self.packages.iter().any(|package| package.name == name)
    }

    pub(crate) fn local_index(&self, name: &str) -> Option<usize> {
        self.packages
            .iter()
            .position(|package| package.source.is_none() && package.name == name)
    }

    /// The packages every package reaches by one `dependencies` entry,
    /// indexed like [`Graph::packages`] (PS-376: the macro-rng walk).
    pub(crate) fn edges(&self) -> &[Vec<usize>] {
        &self.edges
    }

    /// Whether `index` is a workspace member.
    pub(crate) fn is_member(&self, index: usize) -> bool {
        self.members.contains(&index)
    }

    /// The gateway packages of `exception`: the crates.io packages named
    /// `exception.dependency` in the lock entry of `exception.member`. Empty
    /// when the member has no such entry.
    pub(crate) fn gateway_of(&self, exception: &Exception) -> BTreeSet<usize> {
        let Some(start) = self.local_index(&exception.member) else {
            return BTreeSet::new();
        };
        self.edges[start]
            .iter()
            .copied()
            .filter(|&target| {
                let package = self.packages[target];
                package.name == exception.dependency
                    && package.source.as_deref() == Some(rules::CRATES_IO_SOURCE)
            })
            .collect()
    }

    /// Breadth-first walk of the closure of `member`. `gateways[i]` is the
    /// gateway of `exceptions[i]`.
    pub(crate) fn walk(
        &self,
        member: &Member<'_>,
        exceptions: &[Exception],
        gateways: &[BTreeSet<usize>],
    ) -> Walk {
        let mut walk = Walk {
            visited: 0,
            hits: Vec::new(),
            excused: BTreeSet::new(),
        };
        let Some(start) = self.local_index(member.name) else {
            return walk;
        };
        let first: State = (start, BTreeSet::new());
        let mut parents = Parents::new();
        parents.insert(first.clone(), None);
        let mut queue = VecDeque::from([first]);
        while let Some(state) = queue.pop_front() {
            walk.visited += 1;
            for &next in &self.edges[state.0] {
                if self.members.contains(&next) {
                    continue;
                }
                let mut entered = state.1.clone();
                entered.extend(
                    gateways
                        .iter()
                        .enumerate()
                        .filter(|(_, gateway)| gateway.contains(&next))
                        .map(|(index, _)| index),
                );
                let next_state: State = (next, entered);
                if parents.contains_key(&next_state) {
                    continue;
                }
                parents.insert(next_state.clone(), Some(state.clone()));
                if self.is_unexcused_toolkit(&next_state, exceptions, &mut walk) {
                    walk.hits.push(Hit {
                        package: next,
                        path: path_to(&parents, &next_state),
                    });
                    continue;
                }
                queue.push_back(next_state);
            }
        }
        walk
    }

    /// Whether `state` is a toolkit package no passed entry lists; records
    /// the entries that do list it.
    fn is_unexcused_toolkit(
        &self,
        state: &State,
        exceptions: &[Exception],
        walk: &mut Walk,
    ) -> bool {
        let name = self.packages[state.0].name.as_str();
        if !rules::is_transitive_crypto_package(name) {
            return false;
        }
        let listing: Vec<usize> = state
            .1
            .iter()
            .copied()
            .filter(|&index| exceptions[index].packages.iter().any(|p| p == name))
            .collect();
        walk.excused
            .extend(listing.iter().map(|&index| (index, name.to_owned())));
        listing.is_empty()
    }
}

/// The packages from the start of the walk to `state`.
fn path_to(parents: &Parents, state: &State) -> Vec<usize> {
    let mut path = vec![state.0];
    let mut current = state;
    while let Some(Some(parent)) = parents.get(current) {
        path.push(parent.0);
        current = parent;
    }
    path.reverse();
    path
}

/// The package a `dependencies` entry of `owner` names: `name`,
/// `name version` or `name version (source)`.
fn resolve_entry(
    workspace_root: &Path,
    packages: &[&LockedPackage],
    owner: &LockedPackage,
    entry: &str,
) -> Result<usize, Error> {
    let mut words = entry.splitn(3, ' ');
    let name = words.next().unwrap_or_default();
    let version = words.next();
    let source = words
        .next()
        .map(|source| source.trim_start_matches('(').trim_end_matches(')'));
    let found: Vec<usize> = packages
        .iter()
        .enumerate()
        .filter(|(_, package)| {
            package.name == name
                && version.is_none_or(|version| package.version == version)
                && source.is_none_or(|source| package.source.as_deref() == Some(source))
        })
        .map(|(index, _)| index)
        .collect();
    let fail = |reason: String| Error::LockDependency {
        path: workspace_root.join("Cargo.lock"),
        line: owner.line,
        reason,
    };
    match found.as_slice() {
        [one] => Ok(*one),
        [] => Err(fail(format!(
            "{} {} lists the dependency `{entry}`, which is not a package of the lock",
            owner.name, owner.version
        ))),
        _ => Err(fail(format!(
            "{} {} lists the dependency `{entry}`, which names more than one package",
            owner.name, owner.version
        ))),
    }
}

/// Reports each distinct toolkit package of `walk` once, with its path.
pub(crate) fn report_hits(
    member: &Member<'_>,
    graph: &Graph<'_>,
    walk: &Walk,
    report: &mut Report,
) {
    let mut reported: BTreeSet<&str> = BTreeSet::new();
    for hit in &walk.hits {
        let package = graph.packages[hit.package];
        if !reported.insert(package.name.as_str()) {
            continue;
        }
        let path: Vec<String> = hit
            .path
            .iter()
            .map(|node| graph.packages[*node].name.clone())
            .collect();
        report.push(
            Rule::TransitiveCrypto,
            member.name,
            format!(
                "Cargo.lock: native cryptographic toolkit {} {} is in the dependency closure ({}); only {} may have one, apart from the entries of {} (ADR 0004 section 6)",
                package.name,
                package.version,
                path.join(" -> "),
                rules::CRYPTO_CRATE,
                rules::CRYPTO_EXCEPTIONS_PATH
            ),
        );
    }
}
