// SPDX-License-Identifier: AGPL-3.0-only
//! The place that keeps whether the chat list shows the last message of a chat,
//! said in types of the client.
//!
//! As the choice of language ([`crate::port::language`]), it is written before
//! the list changes, and a write that fails changes nothing.

use std::cell::Cell;

use super::language::NotKept;

/// Where the choice about the last messages of the chat list is kept.
pub trait PreviewStore {
    /// Whether the list shows them.
    fn shown(&self) -> bool;

    /// Keeps `shown` as the choice of this device.
    ///
    /// # Errors
    /// [`NotKept`] when the choice could not be written; nothing changed.
    fn keep(&self, shown: bool) -> Result<(), NotKept>;
}

/// Keeps the choice for this run only. The shell falls back to it when the root
/// context has no place that keeps the choice.
#[derive(Debug)]
pub struct RunOnlyPreviews(Cell<bool>);

impl Default for RunOnlyPreviews {
    fn default() -> Self {
        Self(Cell::new(true))
    }
}

impl PreviewStore for RunOnlyPreviews {
    fn shown(&self) -> bool {
        self.0.get()
    }

    fn keep(&self, shown: bool) -> Result<(), NotKept> {
        self.0.set(shown);
        Ok(())
    }
}
