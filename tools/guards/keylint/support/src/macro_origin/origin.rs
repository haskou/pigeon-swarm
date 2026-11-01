// SPDX-License-Identifier: AGPL-3.0-only
//! Where the file that defines a macro comes from, judged by origin and never by name: the file must
//! lie in the cargo registry source of exactly one locked registry release (PS-855, holder H-MO).
//! A path package, a `[patch]`, a vendored or git copy, a file generated into `OUT_DIR` and a file of
//! another workspace member lie elsewhere or have no registry entry in the lock, so none passes.

use super::lock::{Lock, Package};
use std::path::{Component, Path};

/// A macro-defining crate resolved to its lock entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Origin {
    /// Package name.
    pub name: String,
    /// Locked version.
    pub version: String,
    /// The lock `source`.
    pub source: String,
    /// The lock `checksum`.
    pub checksum: String,
}

/// The cargo registry source of crates.io as the lock spells it when the index is the git one. Cargo
/// downloads from the sparse index by default and keeps this source in the lock, so the folder below
/// `registry/src` is named after `index.crates.io`, not after `github.com`.
const CRATES_IO_GIT_INDEX: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// The index folder prefixes (`<host>-<hash>` below `registry/src`) that belong to a registry source:
/// the host of its URL (`sparse+https://index.crates.io/` is `index.crates.io`), and for crates.io under
/// its git-index spelling also the sparse host.
fn registry_hosts(source: &str) -> Vec<&str> {
    if source == CRATES_IO_GIT_INDEX {
        return vec!["github.com", "index.crates.io"];
    }
    let Some(url) = source
        .strip_prefix("registry+")
        .or_else(|| source.strip_prefix("sparse+"))
    else {
        return Vec::new();
    };
    url.split_once("://")
        .and_then(|(_, rest)| rest.split('/').next())
        .filter(|host| !host.is_empty())
        .into_iter()
        .collect()
}

/// Resolves `source_file` (an absolute path) below `<cargo_home>/registry/src/<index>/<name>-<version>/`
/// to the one registry package of `lock` with that name and version.
///
/// # Errors
/// The file is elsewhere, the folder is not `<name>-<version>` of exactly one lock package, that
/// package has no registry source or no checksum, or the index folder is not the one of its source.
pub fn resolve(source_file: &Path, cargo_home: &Path, lock: &Lock) -> Result<Origin, String> {
    let refuse = |why: &str| {
        format!(
            "{} is not a source file of a locked registry crate: {why}",
            source_file.display()
        )
    };
    let registry = cargo_home.join("registry").join("src");
    let relative = source_file
        .strip_prefix(&registry)
        .map_err(|_| refuse(&format!("it is not below {}", registry.display())))?;
    if relative
        .components()
        .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(refuse("the path is not a plain path below the registry"));
    }
    let mut parts = relative.components().filter_map(|part| match part {
        Component::Normal(name) => name.to_str(),
        _ => None,
    });
    let (Some(index), Some(release), Some(_file)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(refuse(
            "the path has no `<index>/<package>-<version>/<file>` shape",
        ));
    };
    let matching: Vec<&Package> = lock
        .packages
        .iter()
        .filter(|package| format!("{}-{}", package.name, package.version) == release)
        .collect();
    let [package] = matching.as_slice() else {
        return Err(refuse(&format!(
            "`{release}` is not exactly one package of Cargo.lock ({} found)",
            matching.len()
        )));
    };
    let Some(source) = package.source.as_deref() else {
        return Err(refuse("the lock entry is a path package"));
    };
    let hosts = registry_hosts(source);
    if hosts.is_empty() {
        return Err(refuse(&format!(
            "the lock source `{source}` is not a registry"
        )));
    }
    if !hosts
        .iter()
        .any(|host| index.starts_with(&format!("{host}-")))
    {
        return Err(refuse(&format!(
            "the index folder `{index}` is not the one of the lock source `{source}`"
        )));
    }
    let Some(checksum) = package.checksum.as_deref() else {
        return Err(refuse("the lock entry has no checksum"));
    };
    Ok(Origin {
        name: package.name.clone(),
        version: package.version.clone(),
        source: source.to_owned(),
        checksum: checksum.to_owned(),
    })
}
