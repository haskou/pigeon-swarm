// SPDX-License-Identifier: AGPL-3.0-only
//! What the source rules read of a member's dependencies and of `Cargo.lock`: the names under
//! which its code can reach one package, and the packages of the lock. The dependency-policy
//! rules themselves are `metadata_check.py` (ADR 0004 sections 3, 6, 9, 11).

use crate::error::{Error, FileAction};
use crate::lockfile;
use crate::metadata::{Member, array_field, optional_string_field, string_field};
use crate::rules;
use std::path::Path;

/// The names under which `member`'s code can reach the `rand` crate: `rand`
/// itself (also reachable through a dependency that re-exports it) and the
/// alias of every renamed `package = "rand"` entry, sorted.
pub(crate) fn rand_crate_names(member: &Member<'_>) -> Result<Vec<String>, Error> {
    package_names(member, rules::RAND_PACKAGE)
}

/// The names under which `member`'s code can reach the package `package`:
/// its own name (also reachable through a dependency that re-exports it) and
/// the alias of every renamed `package = "…"` entry, in any dependency
/// kind, sorted.
pub(crate) fn package_names(member: &Member<'_>, package: &str) -> Result<Vec<String>, Error> {
    let mut names = vec![package.to_owned()];
    for dependency in array_field(member.package, "dependencies")? {
        if string_field(dependency, "name")? == package
            && let Some(alias) = optional_string_field(dependency, "rename")?
        {
            names.push(alias.to_owned());
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// The packages of `<workspace root>/Cargo.lock`.
///
/// # Errors
/// If the file cannot be read or is not in the format the guard reads.
pub(crate) fn read_lock(workspace_root: &Path) -> Result<Vec<lockfile::LockedPackage>, Error> {
    let path = workspace_root.join("Cargo.lock");
    let text = std::fs::read_to_string(&path)
        .map_err(|source| Error::io(FileAction::Read, &path, source))?;
    lockfile::packages(&text).map_err(|format| Error::MalformedLock {
        path,
        line: format.line,
        reason: format.reason,
    })
}
