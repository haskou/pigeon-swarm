// SPDX-License-Identifier: AGPL-3.0-only
//! The resolved dependency graph of `Cargo.lock`, for the rules that walk packages ([`crate::macrorng`],
//! [`crate::clippybans`]). Every `dependencies` entry of a package must name exactly one package of
//! the lock, and a package without a source that is a workspace member is a member node.

use crate::error::Error;
use crate::lockfile::LockedPackage;
use crate::metadata::Member;
use std::collections::BTreeSet;
use std::path::Path;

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

    pub(crate) fn local_index(&self, name: &str) -> Option<usize> {
        self.packages
            .iter()
            .position(|package| package.source.is_none() && package.name == name)
    }

    /// The packages every package reaches by one `dependencies` entry,
    /// indexed like [`Graph::packages`].
    pub(crate) fn edges(&self) -> &[Vec<usize>] {
        &self.edges
    }

    /// Whether `index` is a workspace member.
    pub(crate) fn is_member(&self, index: usize) -> bool {
        self.members.contains(&index)
    }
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
