// SPDX-License-Identifier: AGPL-3.0-only
//! The test hook of the send path: what runs between sealing a message and
//! committing the session record (PS-484, rework of finding F1), and before the
//! transaction that stores the confirmation of a bound session (PS-491), so a
//! test can make another handle of the same profile file write in either gap.
//! It exists only in test builds.

use std::cell::RefCell;

thread_local! {
    /// What runs before each commit of a send; empty unless a test sets it.
    static BEFORE_SEND_COMMIT: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
}

/// Runs the hook of this test, if it set one. The hook is taken out while it
/// runs, so a hook that makes another handle send (which reaches this function
/// again) finds none instead of a borrowed cell.
pub(super) fn run() {
    let Some(mut hook) = BEFORE_SEND_COMMIT.take() else {
        return;
    };
    hook();
    BEFORE_SEND_COMMIT.with_borrow_mut(|slot| {
        if slot.is_none() {
            *slot = Some(hook);
        }
    });
}

/// Clears the hook when dropped, so a test that sets one leaves none behind
/// even when it panics.
#[must_use = "the hook is cleared as soon as the guard is dropped"]
pub(in crate::profile) struct SendCommitHook;

impl Drop for SendCommitHook {
    fn drop(&mut self) {
        BEFORE_SEND_COMMIT.set(None);
    }
}

/// Sets the hook of this test until the returned guard is dropped. It runs once
/// per round of the send between the seal and the commit, and once more before
/// the confirmation of a bound session is stored (the run before the seal of
/// that round).
pub(in crate::profile) fn set(hook: impl FnMut() + 'static) -> SendCommitHook {
    BEFORE_SEND_COMMIT.set(Some(Box::new(hook)));
    SendCommitHook
}
