// SPDX-License-Identifier: AGPL-3.0-only
//! The test hook of the read-back after a commit that raised notices: what runs right before
//! the report reads the notices of the change, so a test makes that read fail the way a store
//! failure would. It exists only in test builds.

use pigeon_store::error::StoreError;

use crate::hook_slot::{self, Armed, HookSlot};

/// A hook of the read-back: the failure it returns is the failure of the read.
type ReadBackHook = Box<dyn FnMut() -> Result<(), StoreError>>;

thread_local! {
    /// What runs before the read-back of every report of this thread; empty unless a test sets
    /// it.
    static BEFORE_READ_BACK: HookSlot<ReadBackHook> = const { hook_slot::empty() };
}

/// Sets the hook that runs before the read-back of every report of this thread until the
/// returned guard is dropped; an error it returns is the error of the read.
pub(crate) fn set_before_read_back(
    hook: impl FnMut() -> Result<(), StoreError> + 'static,
) -> Armed<ReadBackHook> {
    hook_slot::arm(&BEFORE_READ_BACK, Box::new(hook))
}

/// The failure the hook made, if a test armed one.
pub(super) fn before_read_back() -> Option<StoreError> {
    hook_slot::run(&BEFORE_READ_BACK, |hook| hook().err()).flatten()
}
