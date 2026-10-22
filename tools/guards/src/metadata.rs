// SPDX-License-Identifier: AGPL-3.0-only
//! Reading `cargo metadata --no-deps` strictly: every field the guard uses
//! must be present with the right type, so malformed input is an error and
//! never a silent pass.

use crate::error::{Error, FileAction};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Runs `cargo metadata --no-deps --offline` for `manifest_path`.
///
/// `--no-deps` lists exactly the workspace members (no registry access is
/// needed); the resolved graph comes from `Cargo.lock` instead
/// ([`crate::lockfile`]). Cargo's standard error is kept in the error.
pub(crate) fn cargo_metadata(manifest_path: &Path) -> Result<Value, Error> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
        ])
        .arg("--manifest-path")
        .arg(manifest_path)
        .output()
        .map_err(Error::CargoNotStarted)?;
    if !output.status.success() {
        return Err(Error::CargoMetadataFailed {
            manifest: manifest_path.to_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    serde_json::from_slice(&output.stdout).map_err(Error::MetadataNotJson)
}

/// A required string field.
pub(crate) fn string_field<'a>(value: &'a Value, key: &str) -> Result<&'a str, Error> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::MissingField {
            field: key.to_owned(),
            expected: "string",
        })
}

/// A field that may be absent or `null`, but is a string when present.
pub(crate) fn optional_string_field<'a>(
    value: &'a Value,
    key: &str,
) -> Result<Option<&'a str>, Error> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(other) => Err(Error::WrongFieldType {
            field: key.to_owned(),
            expected: "string",
            found: other.to_string(),
        }),
    }
}

/// A required array field.
pub(crate) fn array_field<'a>(value: &'a Value, key: &str) -> Result<&'a Vec<Value>, Error> {
    value
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| Error::MissingField {
            field: key.to_owned(),
            expected: "array",
        })
}

/// A required array of strings.
pub(crate) fn string_array_field<'a>(value: &'a Value, key: &str) -> Result<Vec<&'a str>, Error> {
    array_field(value, key)?
        .iter()
        .map(|item| {
            item.as_str().ok_or_else(|| Error::WrongFieldType {
                field: key.to_owned(),
                expected: "string array",
                found: item.to_string(),
            })
        })
        .collect()
}

/// The kind of a dependency entry (`normal` when absent).
pub(crate) fn dependency_kind(dependency: &Value) -> Result<&str, Error> {
    Ok(optional_string_field(dependency, "kind")?.unwrap_or("normal"))
}

/// One workspace member.
pub(crate) struct Member<'a> {
    /// Package name.
    pub(crate) name: &'a str,
    /// Package version (matched against `Cargo.lock`).
    pub(crate) version: &'a str,
    /// The package entry of the metadata.
    pub(crate) package: &'a Value,
    /// Canonical crate directory (the manifest's parent).
    pub(crate) directory: PathBuf,
}

/// The workspace members, strictly: every id is a string, appears once, and
/// has exactly one package entry; names are unique.
pub(crate) fn members(metadata: &Value) -> Result<Vec<Member<'_>>, Error> {
    let ids = array_field(metadata, "workspace_members")?;
    if ids.is_empty() {
        return Err(Error::NoMembers);
    }
    let packages = array_field(metadata, "packages")?;
    let mut seen_ids = BTreeSet::new();
    let mut seen_names = BTreeSet::new();
    let mut out = Vec::new();
    for id in ids {
        let id = id.as_str().ok_or_else(|| Error::WrongFieldType {
            field: "workspace_members".into(),
            expected: "string array",
            found: id.to_string(),
        })?;
        if !seen_ids.insert(id) {
            return Err(Error::DuplicateMemberId(id.to_owned()));
        }
        let member = member(packages, id)?;
        if !seen_names.insert(member.name) {
            return Err(Error::DuplicateMemberName(member.name.to_owned()));
        }
        out.push(member);
    }
    Ok(out)
}

/// The member with package id `id`.
fn member<'a>(packages: &'a [Value], id: &str) -> Result<Member<'a>, Error> {
    let mut matching = packages
        .iter()
        .filter(|package| package.get("id").and_then(Value::as_str) == Some(id));
    let (Some(package), None) = (matching.next(), matching.next()) else {
        return Err(Error::MemberPackageCount(id.to_owned()));
    };
    let manifest = PathBuf::from(string_field(package, "manifest_path")?);
    let directory = manifest
        .parent()
        .ok_or_else(|| Error::BadManifestPath(manifest.clone()))?;
    let directory = std::fs::canonicalize(directory)
        .map_err(|source| Error::io(FileAction::OpenCrateDirectory, directory, source))?;
    Ok(Member {
        name: string_field(package, "name")?,
        version: string_field(package, "version")?,
        package,
        directory,
    })
}
