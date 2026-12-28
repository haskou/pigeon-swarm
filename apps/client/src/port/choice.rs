// SPDX-License-Identifier: AGPL-3.0-only
//! The place that keeps one choice of the settings pages, said in types of the
//! client.
//!
//! As the choice of language ([`crate::port::language`]), it is written before
//! the page or the chat changes, and a write that fails changes nothing.

use std::cell::Cell;

use super::language::NotKept;

/// Where a choice of the type `T` is kept.
pub trait ChoiceStore<T> {
    /// The choice.
    fn value(&self) -> T;

    /// Keeps `value` as the choice of this device.
    ///
    /// # Errors
    /// [`NotKept`] when the choice could not be written; nothing changed.
    fn keep(&self, value: T) -> Result<(), NotKept>;
}

/// Keeps the choice for this run only. The shell falls back to it when the root
/// context has no place that keeps the choice.
pub struct RunOnlyChoice<T>(Cell<T>);

impl<T> RunOnlyChoice<T> {
    /// The place, with `value` until another choice is made.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(Cell::new(value))
    }
}

impl<T: Copy> ChoiceStore<T> for RunOnlyChoice<T> {
    fn value(&self) -> T {
        self.0.get()
    }

    fn keep(&self, value: T) -> Result<(), NotKept> {
        self.0.set(value);
        Ok(())
    }
}
