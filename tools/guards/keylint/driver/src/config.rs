// SPDX-License-Identifier: AGPL-3.0-only
//! What the driver is told through the environment, and what it reads from the repository.

use pigeon_keylint_support::pinned_sites::Table;
use pigeon_keylint_support::rows::{self, KeyPath};
use std::path::PathBuf;

/// The module of the adapter crate that is the only place for key types, and the directory name next
/// to the crate root file that must hold its source (PS-785 A2, SL-PS799 holder, INSIDE). Which unit is
/// the adapter crate is decided by package, entry and path, not by name: `pigeon_keylint_support::location`.
pub const ADAPTER_MODULE: &str = "keys";

/// The one list of key types: the `disallowed-types` rows of this file, relative to the workspace root.
pub const KEY_ROWS_FILE: &str = "crates/crypto/clippy.toml";

/// What the driver does with the macros that expand in a unit (PS-855, H-MO).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacroOrigin {
    /// Judge every expansion against the reviewed rows and emit an error for each refusal.
    Judge,
    /// Only record which registry crates expanded macros, and emit nothing: for the driver's own
    /// fixture tests of the other rules. The unit report says it was not judged, and the helper
    /// refuses a run that holds such a report, so a run of the lint cannot use this mode.
    Collect,
    /// Judge the macro origins and the key types like [`Self::Judge`] and run no suppression-site rule: for
    /// the product and wasm build rows of the passes (`passes.tsv`, `macro-origin-runs.tsv`), whose feature sets differ from every workspace run
    /// (cargo unifies features per invocation, and the adapter crate's dev-dependency on itself turns
    /// `test-support` on in every workspace run). The pinned digests of the suppression rule describe the
    /// workspace feature sets, so that rule would refuse code the workspace runs already judged; the key rule
    /// has no pins and judges the shipped branch only here (PS-964). The report holds an empty suppression
    /// section.
    JudgeProduct,
}

/// The folder the unit reports go to and the key list.
pub struct Settings {
    /// The repository being analysed (`KEYLINT_ROOT`): the adapter is `crates/crypto/src/keys` below it.
    pub root: PathBuf,
    /// Fresh per-run folder for unit reports (`KEYLINT_REPORT_DIR`).
    pub report_dir: PathBuf,
    /// The key types, from [`KEY_ROWS_FILE`].
    pub key_paths: Vec<KeyPath>,
    /// The text of the table of reviewed suppression sites (`KEYLINT_SUPPRESSION_ROWS`).
    pub rows_text: String,
    /// The table parsed from [`Self::rows_text`] (PS-833).
    pub table: Table,
    /// `KEYLINT_MACRO_ORIGIN`: `judge`, `judge-product` or `collect` (PS-855). Required, so a missing variable fails.
    pub macro_origin: MacroOrigin,
}

impl Settings {
    /// Reads the environment and the key list. Any missing piece is an error: the driver never
    /// analyses against an empty list.
    ///
    /// # Errors
    /// A variable is missing or not absolute, the report folder does not exist, or the list is unreadable.
    pub fn from_environment() -> Result<Self, String> {
        let root = absolute_variable("KEYLINT_ROOT")?;
        let report_dir = absolute_variable("KEYLINT_REPORT_DIR")?;
        if !report_dir.is_dir() {
            return Err(format!(
                "KEYLINT_REPORT_DIR {} is not a folder",
                report_dir.display()
            ));
        }
        let file = root.join(KEY_ROWS_FILE);
        let text = std::fs::read_to_string(&file)
            .map_err(|error| format!("cannot read the key list {}: {error}", file.display()))?;
        let key_paths =
            rows::key_paths(&text).map_err(|error| format!("{}: {error}", file.display()))?;
        let rows_file = absolute_variable("KEYLINT_SUPPRESSION_ROWS")?;
        let rows_text = std::fs::read_to_string(&rows_file).map_err(|error| {
            format!(
                "cannot read the suppression table {}: {error}",
                rows_file.display()
            )
        })?;
        let table = Table::parse(&rows_text)
            .map_err(|error| format!("{}: {error}", rows_file.display()))?;
        let macro_origin = match std::env::var("KEYLINT_MACRO_ORIGIN").as_deref() {
            Ok("judge") => MacroOrigin::Judge,
            Ok("judge-product") => MacroOrigin::JudgeProduct,
            Ok("collect") => MacroOrigin::Collect,
            Ok(other) => {
                return Err(format!(
                    "KEYLINT_MACRO_ORIGIN must be `judge`, `judge-product` or `collect`, got `{other}`"
                ));
            }
            Err(_) => {
                return Err(
                    "KEYLINT_MACRO_ORIGIN is not set; run the driver through just guards-keylint"
                        .to_owned(),
                );
            }
        };
        Ok(Self {
            root,
            report_dir,
            key_paths,
            rows_text,
            table,
            macro_origin,
        })
    }
}

fn absolute_variable(name: &str) -> Result<PathBuf, String> {
    let value = std::env::var_os(name)
        .ok_or_else(|| format!("{name} is not set; run the driver through just guards-keylint"))?;
    let path = PathBuf::from(value);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(format!("{name} must be an absolute path"))
    }
}
