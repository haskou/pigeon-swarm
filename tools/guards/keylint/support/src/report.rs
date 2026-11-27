// SPDX-License-Identifier: AGPL-3.0-only
//! The record every driver run files for the unit it analysed. A cargo run that skips a fresh unit
//! files nothing, and the coverage check turns a missing record into a failure (SL-PS799 holder,
//! FAIL CLOSED: unit coverage).

use crate::macro_origin::MacroSection;
use crate::random_report::RandomSection;
use crate::suppressions::SuppressionSection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write;
use std::fs;
use std::path::Path;
use thiserror::Error;

/// What the driver analysed: one compiled unit of one package.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitReport {
    /// Cargo package name (`CARGO_PKG_NAME`).
    pub package: String,
    /// Entry file relative to the package, with `/` separators (`src/lib.rs`).
    pub entry: String,
    /// True for a unit compiled with `--test` (unit tests, integration tests, benches).
    pub test: bool,
    /// The crate name rustc compiled it under.
    pub crate_name: String,
    /// Sorted `--cfg feature="..."` values of the unit.
    pub features: Vec<String>,
    /// How many key-type violations the unit holds.
    pub violations: u32,
    /// Only for the unit that is the key adapter crate: the macro invocations the parser found in the
    /// files of `src/keys` and the call sites of the expansions the compiler recorded there.
    #[serde(default)]
    pub adapter: Option<AdapterSites>,
    /// The facts of the suppression-site rule (PS-833). Required: a record without the section is
    /// malformed, so a driver that forgot to file it fails the run instead of passing silently.
    pub suppressions: SuppressionSection,
    /// The macro-origin facts (PS-855, H-MO): the crates whose macros expanded in the unit. Required, like
    /// the suppression section: a record without it is malformed.
    pub macros: MacroSection,
    /// The draw functions and generator implementations the unit held; required.
    pub random: RandomSection,
}

/// The two views of "which macros run inside the key adapter", each as sorted `file:start-end` strings
/// (file relative to the adapter folder, byte offsets), so a run can check that they agree.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AdapterSites {
    /// Invocations the compiler's parser found in every file of `src/keys`, whatever their `cfg`.
    pub parsed: Vec<String>,
    /// Call sites of the expansions the compiler recorded inside `src/keys` for this unit.
    pub seen: Vec<String>,
}

/// Why reports could not be written or read.
#[derive(Debug, Error)]
pub enum ReportError {
    /// A file system operation failed.
    #[error("report directory operation failed: {0}")]
    Io(String),
    /// A report file is not a valid record.
    #[error("report file {file} is malformed: {message}")]
    Malformed {
        /// The file name.
        file: String,
        /// What the JSON parser said.
        message: String,
    },
}

impl UnitReport {
    /// File name of this record: the hash of the unit identity, so one unit has one file.
    #[must_use]
    pub fn file_name(&self) -> String {
        let identity = format!(
            "{}\0{}\0{}\0{}\0{}",
            self.package,
            self.entry,
            self.test,
            self.crate_name,
            self.features.join(",")
        );
        let digest = Sha256::digest(identity.as_bytes());
        let hex = digest
            .iter()
            .take(12)
            .fold(String::new(), |mut text, byte| {
                let _ = write!(text, "{byte:02x}");
                text
            });
        format!("unit-{hex}.json")
    }

    /// Writes this record into `directory`.
    ///
    /// # Errors
    /// The directory is missing or not writable.
    pub fn write(&self, directory: &Path) -> Result<(), ReportError> {
        let text =
            serde_json::to_string(self).map_err(|error| ReportError::Io(error.to_string()))?;
        fs::write(directory.join(self.file_name()), text)
            .map_err(|error| ReportError::Io(error.to_string()))
    }
}

/// Reads every `unit-*.json` record of `directory`; any other file name or an unreadable file fails.
///
/// # Errors
/// The directory cannot be read, holds an unexpected file, or a record is malformed.
pub fn read_all(directory: &Path) -> Result<Vec<UnitReport>, ReportError> {
    let mut reports = Vec::new();
    let entries = fs::read_dir(directory).map_err(|error| ReportError::Io(error.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|error| ReportError::Io(error.to_string()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_json = Path::new(&name)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("json"));
        if !(name.starts_with("unit-") && is_json) {
            return Err(ReportError::Malformed {
                file: name,
                message: "not a unit record".to_owned(),
            });
        }
        let text =
            fs::read_to_string(entry.path()).map_err(|error| ReportError::Io(error.to_string()))?;
        let report: UnitReport =
            serde_json::from_str(&text).map_err(|error| ReportError::Malformed {
                file: name.clone(),
                message: error.to_string(),
            })?;
        reports.push(report);
    }
    reports.sort();
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(entry: &str, test: bool) -> UnitReport {
        UnitReport {
            package: "pigeon-crypto".to_owned(),
            entry: entry.to_owned(),
            test,
            crate_name: "pigeon_crypto".to_owned(),
            features: vec!["a".to_owned()],
            violations: 0,
            adapter: None,
            suppressions: crate::suppressions::SuppressionSection::empty("", ""),
            macros: MacroSection::empty(""),
            random: RandomSection::default(),
        }
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let directory =
            std::env::temp_dir().join(format!("keylint-report-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).expect("scratch directory");
        directory
    }

    #[test]
    fn the_same_unit_has_one_file_and_two_modes_have_two() {
        assert_eq!(
            sample("src/lib.rs", false).file_name(),
            sample("src/lib.rs", false).file_name()
        );
        assert_ne!(
            sample("src/lib.rs", false).file_name(),
            sample("src/lib.rs", true).file_name()
        );
    }

    #[test]
    fn written_records_read_back_sorted() {
        let directory = scratch("roundtrip");
        sample("src/lib.rs", true).write(&directory).expect("write");
        sample("src/lib.rs", false)
            .write(&directory)
            .expect("write");
        let read = read_all(&directory).expect("read");
        assert_eq!(
            read,
            vec![sample("src/lib.rs", false), sample("src/lib.rs", true)]
        );
    }

    #[test]
    fn a_foreign_file_in_the_directory_is_refused() {
        let directory = scratch("foreign");
        fs::write(directory.join("notes.txt"), "x").expect("write");
        assert!(matches!(
            read_all(&directory),
            Err(ReportError::Malformed { .. })
        ));
    }

    #[test]
    fn a_malformed_record_is_refused() {
        let directory = scratch("malformed");
        fs::write(directory.join("unit-00.json"), "{}").expect("write");
        assert!(matches!(
            read_all(&directory),
            Err(ReportError::Malformed { .. })
        ));
    }

    #[test]
    fn a_missing_directory_is_refused() {
        let directory = std::env::temp_dir().join("keylint-report-test-missing-directory-xyz");
        assert!(matches!(read_all(&directory), Err(ReportError::Io(_))));
    }
}
