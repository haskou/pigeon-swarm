// SPDX-License-Identifier: AGPL-3.0-only
//! The test hook of the move that an acknowledgement makes: a test arms the failure the next
//! moves of its thread meet before their transaction opens.

use pigeon_store::error::StoreError;

use crate::hook_slot::{self, Armed, HookSlot};

type Fault = Box<dyn FnMut() -> Result<(), StoreError>>;

thread_local! {
    static BEFORE_MOVE: HookSlot<Fault> = const { hook_slot::empty() };
}

/// Makes every acknowledged move of this test thread meet `fault` until the guard drops; an error
/// it returns is the error of the move.
pub(crate) fn set(fault: impl FnMut() -> Result<(), StoreError> + 'static) -> Armed<Fault> {
    hook_slot::arm(&BEFORE_MOVE, Box::new(fault))
}

/// The failure the armed hook returns, if one is armed.
pub(super) fn fail_when_armed() -> Result<(), StoreError> {
    hook_slot::run(&BEFORE_MOVE, |fault| fault()).unwrap_or(Ok(()))
}
