// SPDX-License-Identifier: AGPL-3.0-only
//! The scratch crate that documents one package (condition C2 and C3).
//!
//! A member of the workspace cannot be documented for the matrix: its closure
//! leaves out the features other members switch on, and a closure with C-built
//! dependencies does not cross-compile in the image. The scratch crate depends
//! on the block package, and on every other crate of that package's locked
//! closure that has a feature switched on, at the exact versions of `Cargo.lock` and with the features cargo
//! resolved for each of them in the whole workspace (`cargo metadata`), so the
//! documents show what a member can call and the transitive features (for
//! instance `getrandom` `wasm_js`) match the product's.

use super::error::GenError;
use super::stable::closure_lines;
use super::stamp;
use crate::closure::Graph;
use crate::lockfile::{self, LockedPackage};
use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::Path;

/// The `Cargo.toml` of the scratch crate for `package` at `version`, with the
/// features of its closure from `metadata` and `extra` (a comma list) on the
/// package itself. Pure: [`manifest`] reads the files.
///
/// # Errors
/// If the package is not locked, a crate of its closure does not come from
/// crates.io, or the metadata lacks one of them.
pub fn manifest_text(
    lock: &str,
    metadata: &str,
    package: &str,
    version: &str,
    extra: &str,
) -> Result<String, GenError> {
    let packages: Vec<LockedPackage> = lockfile::packages(lock).map_err(|problem| {
        GenError::malformed(format!("Cargo.lock:{}: {}", problem.line, problem.reason))
    })?;
    let graph = Graph::build(Path::new("Cargo.lock"), &packages, &[])
        .map_err(|error| GenError::malformed(error.to_string()))?;
    let closure = super::block::Closure {
        line: 0,
        member: String::new(),
        docs_package: package.to_owned(),
        docs_version: version.to_owned(),
        extra_features: None,
        triples: None,
        triples_reason: None,
        crates: None,
        dependents: None,
        store: None,
        unread: None,
    };
    let lines = closure_lines(&graph, &closure).map_err(GenError::malformed)?;
    if let Some(other) = lines.iter().find(|line| !line.ends_with(" crates.io")) {
        return Err(GenError::malformed(format!(
            "`{other}` does not come from crates.io: the scratch crate pins registry crates only"
        )));
    }
    let resolved = stamp::features(metadata, &lines).map_err(GenError::malformed)?;
    let mut text = String::from(
        "[package]\nname = \"clippy-sets-docs\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\n\n[lib]\npath = \"lib.rs\"\n\n[dependencies]\n",
    );
    for line in resolved {
        let (identity, features) = line.split_once(": ").unwrap_or((&line, ""));
        let (name, krate_version) = identity.split_once(' ').unwrap_or((identity, ""));
        let mut wanted: BTreeSet<&str> = features
            .split(',')
            .filter(|feature| !feature.is_empty() && *feature != "default")
            .collect();
        if name == package && krate_version == version {
            wanted.extend(extra.split(',').filter(|feature| !feature.is_empty()));
        }
        let is_root = name == package && krate_version == version;
        if wanted.is_empty() && !is_root {
            // Nothing to pin: its dependents ask for what they need, and a
            // target-specific crate (`r-efi`) must not become a dependency of every triple.
            continue;
        }
        let list: Vec<String> = wanted
            .iter()
            .map(|feature| format!("\"{feature}\""))
            .collect();
        let key: String = format!("{name}_{krate_version}")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let _ = writeln!(
            text,
            "{key} = {{ package = \"{name}\", version = \"={krate_version}\", default-features = false, features = [{}] }}",
            list.join(", ")
        );
    }
    text.push_str("\n[workspace]\n");
    Ok(text)
}

/// [`manifest_text`] for the workspace at `root`.
///
/// # Errors
/// As [`manifest_text`], and if `Cargo.lock` or cargo cannot be read.
pub fn manifest(
    root: &Path,
    package: &str,
    version: &str,
    extra: &str,
) -> Result<String, GenError> {
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).map_err(|source| GenError::Io {
        path: root.join("Cargo.lock"),
        source,
    })?;
    let metadata = stamp::resolved_metadata(root).map_err(GenError::malformed)?;
    manifest_text(&lock, &metadata, package, version, extra)
}

/// The scratch crate must have resolved every registry package to the version
/// and source of the repository lock (the documents belong to the locked crates, C1).
///
/// # Errors
/// If a package of the scratch lock is not in the repository lock, or a lock does not read.
pub fn check_lock(root: &Path, scratch: &Path) -> Result<(), GenError> {
    let parse = |path: &Path| -> Result<Vec<LockedPackage>, GenError> {
        let text = std::fs::read_to_string(path).map_err(|source| GenError::Io {
            path: path.to_owned(),
            source,
        })?;
        lockfile::packages(&text).map_err(|problem| {
            GenError::malformed(format!(
                "{}:{}: {}",
                path.display(),
                problem.line,
                problem.reason
            ))
        })
    };
    let locked = parse(&root.join("Cargo.lock"))?;
    let mut problems = Vec::new();
    for package in parse(scratch)? {
        let known = package.source.is_none()
            || locked.iter().any(|found| {
                found.name == package.name
                    && found.version == package.version
                    && found.source == package.source
            });
        if !known {
            problems.push(format!(
                "{} {} ({}) was resolved for the scratch crate but the repository lock does not hold it",
                package.name,
                package.version,
                package.source.unwrap_or_default()
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(GenError::malformed(problems.join("; ")))
    }
}

#[cfg(test)]
mod tests;
