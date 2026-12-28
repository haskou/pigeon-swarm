// SPDX-License-Identifier: AGPL-3.0-only
//! A handle that no test can leave open, however the test ends.

use std::{ops::Deref, thread};

use crate::handle::Handle;

/// A [`Handle`] whose drop closes it and waits until its owner thread was joined, also while a
/// failed test unwinds. A process that exits while that thread still runs can fault inside the C
/// libraries that clean up at exit (ADR 0028 section 2.9, "Shutdown and drop order"), and the
/// signal would hide why the test failed.
pub struct JoinedHandle(Handle);

impl JoinedHandle {
    /// Takes over the close of `handle` and of every clone of it.
    #[must_use]
    pub const fn new(handle: Handle) -> Self {
        Self(handle)
    }
}

impl Deref for JoinedHandle {
    type Target = Handle;

    fn deref(&self) -> &Handle {
        &self.0
    }
}

impl Drop for JoinedHandle {
    /// The wait runs on a thread of its own, as a drop may run inside the runtime of the test.
    fn drop(&mut self) {
        let end = self.0.close();
        let waiting = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("the runtime of the wait starts")
                .block_on(end)
        });
        // An owner thread that panicked is joined too, and a panic here would abort a test that
        // already unwinds.
        let _ = waiting.join();
    }
}
