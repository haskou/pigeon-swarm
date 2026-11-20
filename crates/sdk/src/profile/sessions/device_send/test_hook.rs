// SPDX-License-Identifier: AGPL-3.0-only
//! The test hook of the send path: what runs between sealing a message and
//! committing the session record, and before the transaction that stores the
//! confirmation of a bound session, so a test can make another handle of the
//! same profile file write in either gap. It exists only in test builds.

use crate::hook_slot::{self, Armed, Hook, HookSlot};

thread_local! {
    /// What runs before each commit of a send; empty unless a test sets it.
    static BEFORE_SEND_COMMIT: HookSlot<Hook> = const { hook_slot::empty() };
}

/// Runs the hook of this test, if it set one (see [`hook_slot::run`]: a hook that
/// makes another handle send reaches this function again and finds none).
pub(super) fn run() {
    hook_slot::run(&BEFORE_SEND_COMMIT, |hook| hook());
}

/// Sets the hook of this test until the returned guard is dropped. It runs once
/// per round of the send between the seal and the commit, and once more before
/// the confirmation of a bound session is stored (the run before the seal of
/// that round).
pub(in crate::profile) fn set(hook: impl FnMut() + 'static) -> Armed<Hook> {
    hook_slot::arm(&BEFORE_SEND_COMMIT, Box::new(hook))
}
