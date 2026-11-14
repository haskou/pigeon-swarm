// SPDX-License-Identifier: AGPL-3.0-only
//! What the local-package rule checks for a source-less non-member that has a reviewed row of
//! [`crate::rules::VENDORED_PACKAGES`] (SL-RULE-PS1216 R1b): `cargo metadata` binds the package to the
//! row's directory, and the tree holds exactly the listed files, regular, with the listed SHA-256.

use crate::error::{Error, FileAction};
use crate::metadata::{array_field, optional_string_field, string_field};
use crate::packagekinds::DependencyMetadata;
use crate::rules::VendoredPackage;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

/// What is wrong with the tree of `row` under `workspace_root`; empty when the row admits it.
pub(crate) fn problems(
    row: &VendoredPackage,
    workspace_root: &Path,
    source: &DependencyMetadata,
) -> Result<Vec<String>, Error> {
    let directory = workspace_root.join(row.directory);
    let io = |source| Error::io(FileAction::List, &directory, source);
    let want = std::fs::canonicalize(&directory).map_err(io)?;
    let metadata = source.load(&workspace_root.join("Cargo.toml"))?;
    let mut bound = Vec::new();
    for package in array_field(&metadata, "packages")? {
        if string_field(package, "name")? == row.name
            && string_field(package, "version")? == row.version
            && optional_string_field(package, "source")?.is_none()
        {
            let manifest = Path::new(string_field(package, "manifest_path")?);
            bound.push(
                manifest
                    .parent()
                    .and_then(|dir| std::fs::canonicalize(dir).ok()),
            );
        }
    }
    let mut problems = Vec::new();
    if bound != [Some(want)] {
        problems.push(format!(
            "cargo metadata does not bind it to {} alone",
            row.directory
        ));
    }
    let (mut found, listed) = (
        BTreeSet::new(),
        row.files.lines().map(str::to_owned).collect(),
    );
    walk(&directory, "", &mut found).map_err(io)?;
    for line in found.symmetric_difference(&listed) {
        problems.push(format!(
            "the tree and the reviewed list differ at `{line}` (sha256, path)"
        ));
    }
    Ok(problems)
}

/// Adds a `sha256sum` line for every regular file under `directory` to `found` (lowercase hex,
/// path relative to the tree with `/`) and `non-regular  <path>` for every symlink or other entry,
/// never followed. Names come from the directory listing, so the case and Unicode folding of the
/// host cannot spell a listed name (PS-1108).
fn walk(directory: &Path, prefix: &str, found: &mut BTreeSet<String>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let relative = format!("{prefix}{}", entry.file_name().to_string_lossy());
        if kind.is_dir() {
            walk(&entry.path(), &format!("{relative}/"), found)?;
        } else if kind.is_file() {
            let digest = Sha256::digest(std::fs::read(entry.path())?);
            found.insert(format!("{digest:x}  {relative}"));
        } else {
            found.insert(format!("non-regular  {relative}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
