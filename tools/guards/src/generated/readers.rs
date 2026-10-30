// SPDX-License-Identifier: AGPL-3.0-only
//! The readers store (PS-793): the documents of every locked registry and git
//! crate on each triple of the matrix, written by `tools/guards/clippy-sets.sh`
//! from one scratch crate that pins them all with the features cargo resolved
//! in the workspace.
//!
//! It serves two readers. The selectors `returning` and `taking-bound` read the
//! signatures of the crates of a member's locked closure from it. And the
//! trait impls the other crates write for the types of a block (N11, the
//! orphan rule: a crate that depends on the block's package can add a method
//! to its types) are read from it, so the dependents of a block package, and
//! every locked crate for a `std` block, are no longer unread.
//!
//! A crate is *read* on a triple when the store of that triple holds its
//! document. It is *expected* there when `cargo metadata --filter-platform
//! <triple>` resolves it (a Windows-only crate is not expected on Linux, and
//! its failure to build there says nothing). A crate that is expected and not
//! read stays on the `unread` list of the tables it matters to, and an
//! `applies-to = "all"` block is refused while the list has a crate that no
//! reviewed row accepts ([`super::dependents`]).

use super::corpus::Unit;
use super::error::GenError;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// `(package, version)` of a crate.
pub type Package = (String, String);

fn is_proc_macro(package: &Value) -> bool {
    package
        .get("targets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|target| target.get("kind").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
        .any(|kind| kind == "proc-macro")
}

/// The ids of the packages the product code links: reachable from a workspace
/// crate over normal and dev edges, without crossing a build edge and without
/// entering or expanding through a proc-macro crate. A proc-macro crate and a
/// crate only a build script or a proc-macro uses run on the build machine;
/// their types never appear in a signature the product code can call, so a
/// failure to document them on a triple says nothing (PS-793, criterion 7).
fn linked(packages: &BTreeMap<&str, &Value>, nodes: &[Value]) -> Result<BTreeSet<String>, String> {
    let mut by_id: BTreeMap<&str, &Value> = BTreeMap::new();
    for node in nodes {
        let id = node
            .get("id")
            .and_then(Value::as_str)
            .ok_or("a resolve node without an id")?;
        by_id.insert(id, node);
    }
    let mut reached: BTreeSet<String> = BTreeSet::new();
    let mut pending: Vec<&str> = by_id
        .keys()
        .copied()
        .filter(|id| {
            packages
                .get(id)
                .is_some_and(|package| package.get("source").is_none_or(Value::is_null))
        })
        .collect();
    while let Some(id) = pending.pop() {
        if !reached.insert(id.to_owned()) {
            continue;
        }
        let deps = by_id
            .get(id)
            .and_then(|node| node.get("deps"))
            .and_then(Value::as_array);
        for dep in deps.into_iter().flatten() {
            let Some(target) = dep.get("pkg").and_then(Value::as_str) else {
                continue;
            };
            let builds_only = dep
                .get("dep_kinds")
                .and_then(Value::as_array)
                .is_some_and(|kinds| {
                    !kinds.is_empty()
                        && kinds
                            .iter()
                            .all(|kind| kind.get("kind").and_then(Value::as_str) == Some("build"))
                });
            let macro_crate = packages.get(target).is_some_and(|p| is_proc_macro(p));
            if !builds_only && !macro_crate {
                pending.push(target);
            }
        }
    }
    Ok(reached)
}

/// The registry and git packages the product code links that `cargo metadata`
/// resolves for the triple the metadata was filtered to (see [`linked`]).
///
/// # Errors
/// If the metadata is not the JSON of `cargo metadata`.
pub fn expected(metadata: &str) -> Result<BTreeSet<Package>, String> {
    let json: Value =
        serde_json::from_str(metadata).map_err(|error| format!("cargo metadata: {error}"))?;
    let packages = json
        .get("packages")
        .and_then(Value::as_array)
        .ok_or("cargo metadata has no `packages`")?;
    let by_id: BTreeMap<&str, &Value> = packages
        .iter()
        .filter_map(|package| Some((package.get("id")?.as_str()?, package)))
        .collect();
    let nodes = json
        .get("resolve")
        .and_then(|resolve| resolve.get("nodes"))
        .and_then(Value::as_array)
        .ok_or("cargo metadata has no `resolve.nodes`")?;
    let linked = linked(&by_id, nodes)?;
    let mut found = BTreeSet::new();
    for node in nodes {
        let id = node
            .get("id")
            .and_then(Value::as_str)
            .ok_or("a resolve node without an id")?;
        if !linked.contains(id) {
            continue;
        }
        let package = by_id
            .get(id)
            .ok_or_else(|| format!("cargo metadata resolves `{id}` but lists no such package"))?;
        if package.get("source").is_none_or(Value::is_null) {
            continue;
        }
        let (Some(name), Some(version)) = (
            package.get("name").and_then(Value::as_str),
            package.get("version").and_then(Value::as_str),
        ) else {
            return Err(format!("package `{id}` has no name or version"));
        };
        found.insert((name.to_owned(), version.to_owned()));
    }
    Ok(found)
}

/// The packages whose documents `store` holds.
///
/// # Errors
/// If the folder or a `.unit` record cannot be read.
pub fn documented(store: &Path) -> Result<BTreeSet<Package>, GenError> {
    Ok(super::corpus::units_of(store)?
        .into_iter()
        .map(
            |Unit {
                 package, version, ..
             }| (package, version),
        )
        .collect())
}

/// One locked crate the readers store should hold on a triple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    /// The Cargo package.
    pub package: String,
    /// Its exact version.
    pub version: String,
    /// Where the lock got it: `registry+...` or `git+...?rev|tag|branch=...#...`.
    pub source: String,
    /// The features cargo resolved for it on the triple, without `default`.
    pub features: Vec<String>,
}

fn has_library(package: &Value) -> bool {
    package
        .get("targets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|target| target.get("kind").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
        .any(|kind| matches!(kind, "lib" | "rlib" | "dylib" | "cdylib" | "proc-macro"))
}

/// The registry and git packages with a library that `cargo metadata`
/// resolves, with the features of their resolve node.
///
/// # Errors
/// If the metadata is not the JSON of `cargo metadata`.
pub fn pins(metadata: &str) -> Result<Vec<Pin>, String> {
    let json: Value =
        serde_json::from_str(metadata).map_err(|error| format!("cargo metadata: {error}"))?;
    let packages = json
        .get("packages")
        .and_then(Value::as_array)
        .ok_or("cargo metadata has no `packages`")?;
    let nodes = json
        .get("resolve")
        .and_then(|resolve| resolve.get("nodes"))
        .and_then(Value::as_array)
        .ok_or("cargo metadata has no `resolve.nodes`")?;
    let mut found = Vec::new();
    for node in nodes {
        let id = node
            .get("id")
            .and_then(Value::as_str)
            .ok_or("a resolve node without an id")?;
        let package = packages
            .iter()
            .find(|package| package.get("id").and_then(Value::as_str) == Some(id))
            .ok_or_else(|| format!("cargo metadata resolves `{id}` but lists no such package"))?;
        let Some(source) = package.get("source").and_then(Value::as_str) else {
            continue;
        };
        if !has_library(package) {
            continue;
        }
        let text = |key: &str| package.get(key).and_then(Value::as_str).map(str::to_owned);
        let (Some(name), Some(version)) = (text("name"), text("version")) else {
            return Err(format!("package `{id}` has no name or version"));
        };
        let mut features: Vec<String> = node
            .get("features")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|feature| *feature != "default")
            .map(str::to_owned)
            .collect();
        features.sort();
        found.push(Pin {
            package: name,
            version,
            source: source.to_owned(),
            features,
        });
    }
    found.sort_by(|a, b| (&a.package, &a.version).cmp(&(&b.package, &b.version)));
    Ok(found)
}

/// How a pin is written as a dependency: `version = "=1.2.3"` for the
/// registry, `git = "<url>", rev|tag|branch = "<reference>"` for a git source.
fn dependency_source(pin: &Pin) -> Result<String, GenError> {
    if pin.source.starts_with("registry+") {
        return Ok(format!("version = \"={}\"", pin.version));
    }
    let malformed = || {
        GenError::malformed(format!(
            "`{}` {} has the source `{}`, which the readers crate cannot pin",
            pin.package, pin.version, pin.source
        ))
    };
    let rest = pin.source.strip_prefix("git+").ok_or_else(malformed)?;
    let (location, _) = rest.split_once('#').unwrap_or((rest, ""));
    let (url, query) = location.split_once('?').ok_or_else(malformed)?;
    let (key, value) = query.split_once('=').ok_or_else(malformed)?;
    if !matches!(key, "rev" | "tag" | "branch") {
        return Err(malformed());
    }
    Ok(format!("git = \"{url}\", {key} = \"{value}\""))
}

/// The `Cargo.toml` of the scratch crate that documents every crate of
/// `metadata` (see [`pins`]) with the features cargo resolved for it. A name
/// that appears at two versions is two dependencies with distinct keys.
///
/// # Errors
/// If the metadata does not read or a source cannot be pinned.
pub fn manifest(metadata: &str) -> Result<String, GenError> {
    use std::fmt::Write;
    let mut text = String::from(
        "[package]\nname = \"clippy-sets-docs-readers\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\n\n[lib]\npath = \"lib.rs\"\n\n[dependencies]\n",
    );
    for pin in pins(metadata).map_err(GenError::malformed)? {
        let key: String = format!("{}_{}", pin.package, pin.version)
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let features: Vec<String> = pin.features.iter().map(|f| format!("\"{f}\"")).collect();
        let _ = writeln!(
            text,
            "{key} = {{ package = \"{}\", {}, default-features = false, features = [{}] }}",
            pin.package,
            dependency_source(&pin)?,
            features.join(", ")
        );
    }
    text.push_str("\n[workspace]\n");
    Ok(text)
}

/// `name@version` of the packages `metadata` resolves with a library, which
/// the store holds no document of: the ones `cargo doc` left out because
/// another version of the same crate name took the output folder.
///
/// # Errors
/// If the metadata or the store does not read.
pub fn missing(metadata: &str, store: &Path) -> Result<Vec<String>, GenError> {
    let held = documented(store)?;
    let mut found: Vec<String> = pins(metadata)
        .map_err(GenError::malformed)?
        .into_iter()
        .filter(|pin| !held.contains(&(pin.package.clone(), pin.version.clone())))
        .map(|pin| format!("{}@{}", pin.package, pin.version))
        .collect();
    found.sort();
    Ok(found)
}

/// What was expected and what was read, per triple.
#[derive(Debug, Default)]
pub struct Reading {
    expected: BTreeMap<String, BTreeSet<Package>>,
    documented: BTreeMap<String, BTreeSet<Package>>,
    available: bool,
}

impl Reading {
    /// Reads the metadata of each triple and the store of each triple under
    /// `readers` (a missing folder holds nothing). With `readers` none, no
    /// crate counts as read.
    ///
    /// # Errors
    /// If a metadata text or a store does not read.
    pub fn load(
        readers: Option<&Path>,
        metadata: &BTreeMap<String, String>,
    ) -> Result<Reading, GenError> {
        let mut reading = Reading {
            available: readers.is_some(),
            ..Reading::default()
        };
        for (triple, text) in metadata {
            reading.expected.insert(
                triple.clone(),
                expected(text)
                    .map_err(|problem| GenError::malformed(format!("{triple}: {problem}")))?,
            );
            let store = readers.map(|root| root.join(triple));
            let held = match store.as_deref().filter(|path| path.is_dir()) {
                Some(path) => documented(path)?,
                None => BTreeSet::new(),
            };
            reading.documented.insert(triple.clone(), held);
        }
        Ok(reading)
    }

    /// Whether the readers store exists at all.
    #[must_use]
    pub fn available(&self) -> bool {
        self.available
    }

    /// The `name version source` lines of `candidates` that are expected on a
    /// triple of `triples` and not read there, sorted. With no readers store
    /// every candidate is unread.
    #[must_use]
    pub fn unread(&self, candidates: &[String], triples: &[String]) -> Vec<String> {
        let mut found: Vec<String> = candidates
            .iter()
            .filter(|line| {
                if !self.available {
                    return true;
                }
                let mut parts = line.split(' ');
                let (Some(name), Some(version)) = (parts.next(), parts.next()) else {
                    return true;
                };
                let package = (name.to_owned(), version.to_owned());
                triples.iter().any(|triple| {
                    self.expected
                        .get(triple)
                        .is_some_and(|expected| expected.contains(&package))
                        && !self
                            .documented
                            .get(triple)
                            .is_some_and(|held| held.contains(&package))
                })
            })
            .cloned()
            .collect();
        found.sort();
        found
    }
}

#[cfg(test)]
mod tests;
