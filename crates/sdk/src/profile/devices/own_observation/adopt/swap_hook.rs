// SPDX-License-Identifier: AGPL-3.0-only
//! The test hook of an adoption: what runs inside its transaction right before
//! the compare-and-swap of the own records. A test makes it fail the way a lost
//! swap or a store failure would. It exists only in test builds.

use pigeon_store::error::StoreError;

use crate::hook_slot::{self, Armed, HookSlot};

/// A hook of the swap: the failure it returns rolls the transaction back.
type SwapHook = Box<dyn FnMut() -> Result<(), StoreError>>;

thread_local! {
    /// What runs inside the transaction of an adoption right before the
    /// compare-and-swap of the own records; empty unless a test sets it.
    static BEFORE_ADOPTION_SWAP: HookSlot<SwapHook> = const { hook_slot::empty() };
}

/// Sets the hook that runs before the swap of every adoption of this test
/// thread until the returned guard is dropped; an error it returns rolls the
/// transaction back.
pub(in crate::profile) fn set_before_adoption_swap(
    hook: impl FnMut() -> Result<(), StoreError> + 'static,
) -> Armed<SwapHook> {
    hook_slot::arm(&BEFORE_ADOPTION_SWAP, Box::new(hook))
}

/// Runs inside the transaction of an adoption right before the swap of the own
/// records, so a test can make the swap fail (see [`set_before_adoption_swap`]).
/// The failure the hook made, if any.
pub(super) fn before_adoption_swap() -> Option<StoreError> {
    hook_slot::run(&BEFORE_ADOPTION_SWAP, |hook| hook().err()).flatten()
}
