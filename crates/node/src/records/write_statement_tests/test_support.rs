// SPDX-License-Identifier: AGPL-3.0-only
//! Helpers shared by the tests of the row-replacing scan.

use std::fs;
use std::path::PathBuf;

use super::include_walk_tests::replacing_statements_of_file;
use super::scan_error_tests::ScanError;

/// A directory of this test under the system temp directory, empty and removed
/// when dropped. Not inside the repository: nothing is written there.
pub(super) struct ScratchCrate {
    pub(super) root: PathBuf,
}

impl ScratchCrate {
    pub(super) fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("ps428-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        Self { root }
    }

    /// Writes `text` to `relative` under the crate and returns its path.
    pub(super) fn write(&self, relative: &str, text: &str) -> PathBuf {
        let path = self.root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        path
    }

    pub(super) fn scan(&self, relative: &str) -> Result<Vec<&'static str>, ScanError> {
        replacing_statements_of_file(&self.root.join(relative), &self.root)
    }
}

impl Drop for ScratchCrate {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The statements found, in a fixed order, so two scans compare equal.
pub(super) fn sorted(
    found: Result<Vec<&'static str>, ScanError>,
) -> Result<Vec<&'static str>, ScanError> {
    found.map(|mut statements| {
        statements.sort_unstable();
        statements
    })
}
