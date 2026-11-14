// SPDX-License-Identifier: AGPL-3.0-only
//! Which locked packages are procedural macros, for [`crate::macrorng`]
//! (PS-376).
//!
//! `Cargo.lock` and `cargo metadata --no-deps` cannot say it: the lock has no
//! target kinds, and `--no-deps` lists only the workspace members. The kind
//! of a dependency is in the full `cargo metadata` output
//! (`packages[].targets[].kind` holds `proc-macro`), which needs the manifest
//! of every locked package on disk. [`DependencyMetadata`] says where that
//! output comes from:
//! - [`DependencyMetadata::Cargo`] (the default) runs
//!   `cargo metadata --offline --locked` once, and only when a rule needs a
//!   kind, so a workspace with no candidate package never needs the
//!   registry. Inside `./dev` the cargo volumes hold the manifests after any
//!   build or `cargo fetch --locked`; when they do not, the run fails with
//!   [`Error::DependencyMetadataFailed`], never with a pass;
//! - [`DependencyMetadata::Given`] is output the caller already has (the
//!   fixtures keep a trimmed copy next to each workspace, the binary reads a
//!   file with `--dependency-metadata`). It is read by the same code.
//!
//! A package the lock lists but the metadata does not is an
//! [`Error::PackageNotInMetadata`]: the guard could not look.

use crate::error::{Error, FileAction};
use crate::metadata::{array_field, string_array_field, string_field};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

/// Where the kinds of dependency packages come from.
#[derive(Debug, Clone, Default)]
pub enum DependencyMetadata {
    /// Run `cargo metadata --format-version 1 --offline --locked` on the
    /// workspace manifest, when a rule needs the kind of a package.
    #[default]
    Cargo,
    /// The output of `cargo metadata` with dependencies, already parsed.
    Given(Value),
}

impl DependencyMetadata {
    /// The full `cargo metadata` output: given, or run on `workspace_manifest`.
    pub(crate) fn load(&self, workspace_manifest: &Path) -> Result<Value, Error> {
        match self {
            DependencyMetadata::Given(value) => Ok(value.clone()),
            DependencyMetadata::Cargo => cargo_full_metadata(workspace_manifest),
        }
    }

    /// Reads `cargo metadata` output (with dependencies) from `path`.
    ///
    /// # Errors
    /// If the file cannot be read or is not JSON. Its shape is checked when
    /// a rule uses it.
    pub fn from_file(path: &Path) -> Result<Self, Error> {
        let bytes =
            std::fs::read(path).map_err(|source| Error::io(FileAction::Read, path, source))?;
        serde_json::from_slice(&bytes)
            .map(DependencyMetadata::Given)
            .map_err(Error::MetadataNotJson)
    }
}

/// Whether each `(name, version)` package of the metadata has a
/// procedural-macro target.
pub(crate) struct PackageKinds {
    /// `true` when any package of that name and version has one (two
    /// sources can carry the same pair; the answer errs towards macro).
    proc_macro: BTreeMap<(String, String), bool>,
}

impl PackageKinds {
    /// The kinds from `source`, running cargo on `workspace_manifest` for
    /// [`DependencyMetadata::Cargo`].
    pub(crate) fn load(
        source: &DependencyMetadata,
        workspace_manifest: &Path,
    ) -> Result<Self, Error> {
        Self::from_metadata(&source.load(workspace_manifest)?)
    }

    /// Reads `packages[].{name, version, targets[].kind}` strictly: a missing
    /// or mistyped field is an error.
    pub(crate) fn from_metadata(metadata: &Value) -> Result<Self, Error> {
        let mut proc_macro = BTreeMap::new();
        for package in array_field(metadata, "packages")? {
            let key = (
                string_field(package, "name")?.to_owned(),
                string_field(package, "version")?.to_owned(),
            );
            let mut is_macro = false;
            for target in array_field(package, "targets")? {
                is_macro |= string_array_field(target, "kind")?.contains(&"proc-macro");
            }
            *proc_macro.entry(key).or_insert(false) |= is_macro;
        }
        Ok(Self { proc_macro })
    }

    /// Whether `name` `version` has a procedural-macro target.
    ///
    /// # Errors
    /// [`Error::PackageNotInMetadata`] when the metadata does not list it.
    pub(crate) fn is_proc_macro(&self, name: &str, version: &str) -> Result<bool, Error> {
        self.proc_macro
            .get(&(name.to_owned(), version.to_owned()))
            .copied()
            .ok_or_else(|| Error::PackageNotInMetadata {
                name: name.to_owned(),
                version: version.to_owned(),
            })
    }
}

/// `cargo metadata` with dependencies, offline and against the lock as it is.
fn cargo_full_metadata(manifest_path: &Path) -> Result<Value, Error> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--offline", "--locked"])
        .arg("--manifest-path")
        .arg(manifest_path)
        .output()
        .map_err(Error::CargoNotStarted)?;
    if !output.status.success() {
        return Err(Error::DependencyMetadataFailed {
            manifest: manifest_path.to_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    serde_json::from_slice(&output.stdout).map_err(Error::MetadataNotJson)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn kinds(packages: &Value) -> PackageKinds {
        PackageKinds::from_metadata(&json!({ "packages": packages })).unwrap()
    }

    fn target(kind: &[&str]) -> Value {
        json!({ "kind": kind })
    }

    #[test]
    fn a_proc_macro_target_marks_the_package() {
        let table = kinds(&json!([
            {"name": "derive", "version": "1.0.0", "targets": [target(&["proc-macro"])]},
            {"name": "plain", "version": "1.0.0", "targets": [target(&["lib"]), target(&["custom-build"])]},
        ]));
        assert!(table.is_proc_macro("derive", "1.0.0").unwrap());
        assert!(!table.is_proc_macro("plain", "1.0.0").unwrap());
    }

    #[test]
    fn a_package_is_a_macro_when_any_target_of_the_same_name_and_version_is() {
        let table = kinds(&json!([
            {"name": "twin", "version": "1.0.0", "targets": [target(&["lib"])]},
            {"name": "twin", "version": "1.0.0", "targets": [target(&["proc-macro"])]},
        ]));
        assert!(table.is_proc_macro("twin", "1.0.0").unwrap());
    }

    #[test]
    fn a_package_the_metadata_does_not_list_is_an_error_not_a_non_macro() {
        let table = kinds(&json!([]));
        let error = table.is_proc_macro("ghost", "1.0.0").unwrap_err();
        assert!(
            matches!(&error, Error::PackageNotInMetadata { name, .. } if name == "ghost"),
            "{error}"
        );
        let table = kinds(&json!([{"name": "a", "version": "1.0.0", "targets": []}]));
        assert!(table.is_proc_macro("a", "2.0.0").is_err());
    }

    #[test]
    fn malformed_metadata_is_an_error() {
        let bad = [
            json!({}),
            json!({"packages": "x"}),
            json!({"packages": [{"version": "1", "targets": []}]}),
            json!({"packages": [{"name": "a", "targets": []}]}),
            json!({"packages": [{"name": "a", "version": "1"}]}),
            json!({"packages": [{"name": "a", "version": "1", "targets": [{}]}]}),
            json!({"packages": [{"name": "a", "version": "1", "targets": [{"kind": "proc-macro"}]}]}),
            json!({"packages": [{"name": "a", "version": "1", "targets": [{"kind": [1]}]}]}),
        ];
        for metadata in &bad {
            assert!(PackageKinds::from_metadata(metadata).is_err(), "{metadata}");
        }
    }

    #[test]
    fn real_cargo_output_marks_a_known_procedural_macro() {
        // The guard tool's own workspace: `thiserror` brings `thiserror-impl`,
        // a procedural macro, and `serde_json` is a plain library. This is
        // the one test that reads real `cargo metadata` output (offline: the
        // packages are in the cargo cache of any build of this crate).
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let kinds = PackageKinds::load(&DependencyMetadata::Cargo, &manifest).unwrap();
        let find = |name: &str| {
            kinds
                .proc_macro
                .iter()
                .find(|((package, _), _)| package == name)
                .map(|(_, is_macro)| *is_macro)
        };
        assert_eq!(find("thiserror-impl"), Some(true));
        assert_eq!(find("serde_json"), Some(false));
    }

    #[test]
    fn a_file_that_is_not_json_is_an_error() {
        let path = std::env::temp_dir().join(format!(
            "pigeon-guards-kinds-{}-not-json.json",
            std::process::id()
        ));
        std::fs::write(&path, "not json").unwrap();
        let result = DependencyMetadata::from_file(&path);
        let _ = std::fs::remove_file(&path);
        assert!(matches!(result, Err(Error::MetadataNotJson(_))));
        assert!(matches!(
            DependencyMetadata::from_file(&path),
            Err(Error::Io { .. })
        ));
    }
}
