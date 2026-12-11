// SPDX-License-Identifier: AGPL-3.0-only
//! What the driver is told through the environment, and what it reads from the repository.

use pigeon_keylint_support::pinned_sites::Table;
use std::path::PathBuf;

/// The folder the unit reports go to and the suppression table.
pub struct Settings {
    /// Fresh per-run folder for unit reports (`KEYLINT_REPORT_DIR`).
    pub report_dir: PathBuf,
    /// The text of the table of reviewed suppression sites (`KEYLINT_SUPPRESSION_ROWS`).
    pub rows_text: String,
    /// The table parsed from [`Self::rows_text`].
    pub table: Table,
}

impl Settings {
    /// Reads the environment and the suppression table. Any missing piece is an error.
    ///
    /// # Errors
    /// A variable is missing or not absolute, the report folder does not exist, or the table is
    /// unreadable or malformed.
    pub fn from_environment() -> Result<Self, String> {
        let report_dir = absolute_variable("KEYLINT_REPORT_DIR")?;
        if !report_dir.is_dir() {
            return Err(format!(
                "KEYLINT_REPORT_DIR {} is not a folder",
                report_dir.display()
            ));
        }
        let rows_file = absolute_variable("KEYLINT_SUPPRESSION_ROWS")?;
        let rows_text = std::fs::read_to_string(&rows_file).map_err(|error| {
            format!(
                "cannot read the suppression table {}: {error}",
                rows_file.display()
            )
        })?;
        let table = Table::parse(&rows_text)
            .map_err(|error| format!("{}: {error}", rows_file.display()))?;
        Ok(Self {
            report_dir,
            rows_text,
            table,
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
