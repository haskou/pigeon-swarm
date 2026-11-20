// SPDX-License-Identifier: AGPL-3.0-only
//! The test hooks of this crate: code that a test makes run in a gap of product
//! code, where another handle of the same profile file could write (CR-MODREV-1120
//! F6). A gap owns one thread-local [`HookSlot`]; this module is the one place
//! that arms it, clears it and runs what it holds. It exists only in test
//! builds.
//!
//! Two behaviours, one function each:
//! - [`run`] takes the hook out of its slot while it runs, so a hook that makes
//!   another handle reach the same gap finds the slot empty instead of a
//!   borrowed cell, and puts the hook back afterwards: the gap fires on every
//!   pass (a retry loop reaches it again).
//! - [`run_once`] takes the hook out and does not put it back: the gap fires one
//!   time and the hook, with whatever it captured, is dropped.
//!
//! Arming returns an [`Armed`] guard that clears the slot when it is dropped, so
//! a test that arms a hook leaves none behind even when it panics.

use std::{cell::RefCell, thread::LocalKey};

/// The hook of a gap that passes nothing and returns nothing.
pub(crate) type Hook = Box<dyn FnMut()>;

/// What a gap keeps: empty unless a test armed it.
pub(crate) type HookSlot<H> = RefCell<Option<H>>;

/// An empty slot, for the initializer of the `thread_local!` of a gap.
pub(crate) const fn empty<H>() -> HookSlot<H> {
    RefCell::new(None)
}

/// Clears the slot it was made for when dropped.
#[must_use = "the hook is cleared as soon as the guard is dropped"]
pub(crate) struct Armed<H: 'static> {
    slot: &'static LocalKey<HookSlot<H>>,
}

impl<H: 'static> Drop for Armed<H> {
    fn drop(&mut self) {
        self.slot.set(None);
    }
}

/// Puts `hook` in `slot` of this test thread until the returned guard is
/// dropped.
pub(crate) fn arm<H: 'static>(slot: &'static LocalKey<HookSlot<H>>, hook: H) -> Armed<H> {
    slot.set(Some(hook));
    Armed { slot }
}

/// Whether a test armed `slot` and has not cleared it.
pub(crate) fn is_armed<H: 'static>(slot: &'static LocalKey<HookSlot<H>>) -> bool {
    slot.with_borrow(Option::is_some)
}

/// Runs `call` on the hook of `slot`, if a test armed one, and returns what it
/// returned. The hook is out of the slot while `call` runs and goes back after,
/// unless `call` armed another one meanwhile.
pub(crate) fn run<H: 'static, R>(
    slot: &'static LocalKey<HookSlot<H>>,
    call: impl FnOnce(&mut H) -> R,
) -> Option<R> {
    let mut hook = slot.take()?;
    let result = call(&mut hook);
    slot.with_borrow_mut(|held| {
        if held.is_none() {
            *held = Some(hook);
        }
    });
    Some(result)
}

/// Runs `call` on the hook of `slot`, if a test armed one, and leaves the slot
/// empty: the next pass through the gap finds no hook.
pub(crate) fn run_once<H: 'static, R>(
    slot: &'static LocalKey<HookSlot<H>>,
    call: impl FnOnce(H) -> R,
) -> Option<R> {
    slot.take().map(call)
}
