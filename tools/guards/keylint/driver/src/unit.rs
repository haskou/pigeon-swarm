// SPDX-License-Identifier: AGPL-3.0-only
//! The identity of the compiled unit, read from the rustc command line cargo builds, and its report.

use crate::config::Settings;
use pigeon_keylint_support::doctest::DOCTEST_ENTRY;
use pigeon_keylint_support::location;
use pigeon_keylint_support::macro_origin::MacroSection;
use pigeon_keylint_support::report::{AdapterSites, UnitReport};
use pigeon_keylint_support::suppressions::SuppressionSection;
use rustc_middle::ty::TyCtxt;
use std::path::{Path, PathBuf};

/// One rustc invocation of a workspace member.
pub struct Unit {
    /// Cargo package (`CARGO_PKG_NAME`).
    pub package: String,
    /// `--crate-name`.
    pub crate_name: String,
    /// The root source file as cargo passed it.
    pub input: PathBuf,
    /// Entry relative to the package manifest folder.
    pub entry: String,
    /// Compiled with `--test`.
    pub test: bool,
    /// The `feature="..."` cfgs of the unit, sorted.
    pub features: Vec<String>,
    /// The working directory rustc was started in: relative paths in spans are relative to it.
    pub base: PathBuf,
    /// The folder of the package manifest (`CARGO_MANIFEST_DIR`): row files are relative to it.
    pub manifest_directory: PathBuf,
}

fn variable(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| {
        format!("{name} is not set; the driver only runs as cargo's RUSTC_WORKSPACE_WRAPPER")
    })
}

impl Unit {
    /// Reads the unit from the rustc arguments and cargo's environment.
    ///
    /// # Errors
    /// The command line has no crate name or source file, or cargo's variables are missing.
    pub fn from_arguments(arguments: &[String]) -> Result<Self, String> {
        let package = variable("CARGO_PKG_NAME")?;
        let manifest_directory = PathBuf::from(variable("CARGO_MANIFEST_DIR")?);
        let base =
            std::env::current_dir().map_err(|error| format!("no working directory: {error}"))?;
        let named = arguments
            .iter()
            .position(|argument| argument == "--crate-name")
            .and_then(|position| arguments.get(position + 1))
            .cloned();
        let from_stdin = arguments.iter().any(|argument| argument == "-");
        let (crate_name, input, entry) = if from_stdin {
            // A doctest: rustdoc pipes the source in and names the crate `rust_out` unless told otherwise.
            (
                named.unwrap_or_else(|| "rust_out".to_owned()),
                PathBuf::from("-"),
                DOCTEST_ENTRY.to_owned(),
            )
        } else {
            let input = arguments
                .iter()
                .find(|argument| {
                    !argument.starts_with('-')
                        && Path::new(argument)
                            .extension()
                            .is_some_and(|extension| extension == "rs")
                })
                .map(PathBuf::from)
                .ok_or("the command line has no .rs source file")?;
            let entry =
                location::unit_entry(&manifest_directory, &base, &input).ok_or_else(|| {
                    format!(
                        "{} is outside the package folder {}",
                        input.display(),
                        manifest_directory.display()
                    )
                })?;
            (
                named.ok_or("the command line has no --crate-name")?,
                input,
                entry,
            )
        };
        let test = arguments.iter().any(|argument| argument == "--test");
        let mut features: Vec<String> = arguments
            .windows(2)
            .filter(|pair| pair[0] == "--cfg")
            .filter_map(|pair| {
                pair[1]
                    .strip_prefix("feature=\"")
                    .and_then(|rest| rest.strip_suffix('"'))
                    .map(str::to_owned)
            })
            .collect();
        features.sort();
        Ok(Self {
            package,
            crate_name,
            input,
            entry,
            test,
            features,
            base,
            manifest_directory,
        })
    }

    /// Files the report of this unit; a report that cannot be written is an error of the compilation.
    pub fn file_report(
        &self,
        tcx: TyCtxt<'_>,
        settings: &Settings,
        violations: u32,
        adapter: Option<AdapterSites>,
        suppressions: SuppressionSection,
        macros: MacroSection,
    ) {
        let report = UnitReport {
            package: self.package.clone(),
            entry: self.entry.clone(),
            test: self.test,
            crate_name: self.crate_name.clone(),
            features: self.features.clone(),
            violations,
            adapter,
            suppressions,
            macros,
        };
        if let Err(error) = report.write(&settings.report_dir) {
            tcx.dcx()
                .err(format!("keylint: cannot file the unit report: {error}"));
        }
    }
}
