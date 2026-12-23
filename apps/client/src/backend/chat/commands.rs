// SPDX-License-Identifier: AGPL-3.0-only
//! The commands of the person that run now, so the inbox loop can end a quiet
//! read for them: the library runs one call at a time, and such a read holds it
//! for its whole window.
//!
//! Every port call is counted from the moment it is taken until its task ends,
//! in the one place that starts them (`thread::spawn`). What the runtime does
//! by itself (the retries, the renewals, the rotations) is no command and is
//! never counted.

use tokio::sync::watch;

/// The count of the commands that run. Clones share it.
#[derive(Clone)]
pub(super) struct Commands(watch::Sender<usize>);

impl Default for Commands {
    fn default() -> Self {
        Self(watch::Sender::new(0))
    }
}

impl Commands {
    /// Counts one more command, until the returned guard is dropped: at its
    /// end, or when the quit aborts it.
    pub(super) fn begin(&self) -> Running {
        self.0.send_modify(|count| *count += 1);
        Running(self.clone())
    }

    /// Whether a command runs.
    pub(super) fn any_runs(&self) -> bool {
        *self.0.borrow() > 0
    }

    /// Ready as soon as a command runs.
    pub(super) async fn one_runs(&self) {
        // The wait fails only without a sender, and `self` is one.
        let _ = self.0.subscribe().wait_for(|count| *count > 0).await;
    }
}

/// One command that runs.
pub(super) struct Running(Commands);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.0.send_modify(|count| *count -= 1);
    }
}
