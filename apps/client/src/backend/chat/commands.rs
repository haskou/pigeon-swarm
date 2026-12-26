// SPDX-License-Identifier: AGPL-3.0-only
//! The commands of the person that run now, so that the inbox loop ends a quiet
//! read for them, and a pass of the retries each read before a resend: the library
//! runs one command at a time (it answers a read of the profile beside it), and a
//! read of the inbox holds it, a quiet one for its whole window and one before a
//! resend until the node answers. The loop ends no two of its own reads in a row.
//!
//! Every port call is counted from the moment it is taken until its answer is
//! sent, in the one place that starts them (`thread::spawn_answering`), also one
//! that the UI makes by itself, as the read of a chat after a message came. The
//! notices about the own devices make their calls outside the runtime, and count
//! what the person asks for there (`backend::notices`). What the app does by
//! itself (the retries, the renewals, the rotations, the confirm that follows an
//! add) is no command and is never counted.

use tokio::sync::watch;

/// The count of the commands that run. Clones share it.
#[derive(Clone)]
pub(in crate::backend) struct Commands(watch::Sender<usize>);

impl Default for Commands {
    fn default() -> Self {
        Self(watch::Sender::new(0))
    }
}

impl Commands {
    /// Counts one more command, until the returned guard is dropped: at its
    /// end, or when the quit aborts it.
    pub(in crate::backend) fn begin(&self) -> Running {
        self.0.send_modify(|count| *count += 1);
        Running(self.clone())
    }

    /// Whether a command runs.
    pub(in crate::backend) fn any_runs(&self) -> bool {
        *self.0.borrow() > 0
    }

    /// Ready as soon as a command runs.
    pub(in crate::backend) async fn one_runs(&self) {
        // The wait fails only without a sender, and `self` is one.
        let _ = self.0.subscribe().wait_for(|count| *count > 0).await;
    }
}

/// One command that runs.
pub(in crate::backend) struct Running(Commands);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.0.send_modify(|count| *count -= 1);
    }
}
