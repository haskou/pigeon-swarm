// SPDX-License-Identifier: AGPL-3.0-only
//! The two observations of the linking device: what the test
//! process holds open, and what a directory holds.
//!
//! The new device keeps the account's secrets in memory until it is activated
//! (spec section 3.2; ADR 0025 section 2.8.5; ADR 0004 section 12). A store, a
//! key file or a profile keeps its file open for as long as it lives, so a
//! draft or a port that wrote one before the activation shows here as a regular
//! file the process holds open and did not hold before. The directory the
//! device is activated into stays empty until the activation writes it.
//!
//! The open files are read from `/proc/self/fd`. Linux has it, so there a
//! missing table fails the test instead of skipping it; on a system without it
//! the probe reads nothing and only the directory walk runs. The table is read
//! twice and only the files present both times count, so a file another thread
//! opens and closes at the moment of the read is not taken for a held one.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::Duration,
};

use pigeon_crypto::clock::Timer;
use pigeon_platform::timer::TokioTimer;

/// Where the kernel lists the open descriptors of this process.
const DESCRIPTOR_TABLE: &str = "/proc/self/fd";

/// The pause between the two reads of the table.
const SECOND_READ_AFTER: Duration = Duration::from_millis(20);

/// The regular files this process held open when the check started.
pub(super) struct OpenFiles {
    at_start: Option<BTreeSet<PathBuf>>,
}

impl OpenFiles {
    /// The regular files held open now, as the start of a check.
    pub(super) async fn now() -> Self {
        Self {
            at_start: held_open().await,
        }
    }

    /// Whether this system lists the open descriptors, so that the checks of
    /// this value see a file the process opened.
    pub(super) const fn reads_descriptors(&self) -> bool {
        self.at_start.is_some()
    }

    /// The regular files held open now that were not held at the start; empty
    /// on a system that does not list its open descriptors.
    pub(super) async fn opened_since(&self) -> Vec<PathBuf> {
        let (Some(at_start), Some(now)) = (&self.at_start, held_open().await) else {
            return Vec::new();
        };
        now.difference(at_start).cloned().collect()
    }

    /// Fails when the process holds a regular file open that it did not hold
    /// at the start; `step` names where the linking is.
    pub(super) async fn assert_none_opened(&self, step: &str) {
        let opened = self.opened_since().await;
        assert!(
            opened.is_empty(),
            "{step}: the process holds files open that it did not hold at the start: {opened:?}"
        );
    }
}

/// Every entry under `directory`, at any depth, sorted.
pub(super) fn entries_under(directory: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(&next).expect("a readable directory") {
            let path = entry.expect("a readable directory entry").path();
            if path.is_dir() {
                pending.push(path.clone());
            }
            found.push(path);
        }
    }
    found.sort();
    found
}

/// The regular files present in two reads of the descriptor table, or `None`
/// on a system that has no table.
async fn held_open() -> Option<BTreeSet<PathBuf>> {
    let first = read_descriptor_table()?;
    TokioTimer.sleep(SECOND_READ_AFTER).await;
    let second = read_descriptor_table()?;
    Some(first.intersection(&second).cloned().collect())
}

/// One read of the descriptor table: the path of every descriptor that is open
/// on a regular file. Sockets, pipes, devices, directories and the event
/// descriptors of the runtime are not regular files.
fn read_descriptor_table() -> Option<BTreeSet<PathBuf>> {
    let Ok(entries) = std::fs::read_dir(DESCRIPTOR_TABLE) else {
        assert_ne!(
            std::env::consts::OS,
            "linux",
            "Linux lists the open descriptors in {DESCRIPTOR_TABLE}: the probe must not skip there"
        );
        return None;
    };
    let mut files = BTreeSet::new();
    for entry in entries {
        // A descriptor closed while the table is read is not held open.
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(metadata) = std::fs::metadata(entry.path()) else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        if let Ok(target) = std::fs::read_link(entry.path()) {
            files.insert(target);
        }
    }
    Some(files)
}
