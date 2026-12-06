// SPDX-License-Identifier: AGPL-3.0-only
//! What the test process holds open. Compiled by the unit tests of the library
//! and, by its path, by the integration tests of the new device's linking.
//!
//! The new device keeps the account's secrets in memory until it is activated
//! (spec section 3.2; ADR 0025 section 2.8.5; ADR 0004 section 12). A store, a
//! key file or a profile keeps its file open for as long as it lives, so a
//! draft or a port that wrote one before the activation shows here as a regular
//! file the process holds open and did not hold before.
//!
//! The open files are read from `/proc/self/fd`. Linux has it, so there a
//! missing table fails the test instead of skipping it; on a system without it
//! the probe reads nothing. The table is read
//! twice and only the files present both times count, so a file another thread
//! opens and closes at the moment of the read is not taken for a held one.

use std::{collections::BTreeSet, path::PathBuf, time::Duration};

use pigeon_crypto::clock::Timer;
use pigeon_platform::timer::TokioTimer;

/// Where the kernel lists the open descriptors of this process.
const DESCRIPTOR_TABLE: &str = "/proc/self/fd";

/// The pause between the two reads of the table.
const SECOND_READ_AFTER: Duration = Duration::from_millis(20);

/// The regular files this process held open when the check started.
pub(crate) struct OpenFiles {
    at_start: Option<BTreeSet<PathBuf>>,
}

impl OpenFiles {
    /// The regular files held open now, as the start of a check.
    pub(crate) async fn now() -> Self {
        Self {
            at_start: held_open().await,
        }
    }

    /// The regular files held open now that were not held at the start, or
    /// `None` on a system that does not list its open descriptors.
    pub(crate) async fn opened_since(&self) -> Option<Vec<PathBuf>> {
        let now = held_open().await?;
        Some(now.difference(self.at_start.as_ref()?).cloned().collect())
    }

    /// Fails when the process holds a regular file open that it did not hold
    /// at the start; `step` names where the linking is.
    pub(crate) async fn assert_none_opened(&self, step: &str) {
        let opened = self.opened_since().await.unwrap_or_default();
        assert!(
            opened.is_empty(),
            "{step}: the process holds files open that it did not hold at the start: {opened:?}"
        );
    }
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
