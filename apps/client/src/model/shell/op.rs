// SPDX-License-Identifier: AGPL-3.0-only
//! The number of an operation: a call whose answer can come late, such as a
//! search, an add, a read of a settings page or the copy of a node ID.
//!
//! The shell numbers each such operation it asks the driver for, and the
//! answer comes back with the number. The shell takes an answer only when its
//! number is the one of the operation that still waits: an answer that comes
//! late, after the person closed the dialog and asked something else, never
//! lands in the new operation. One late answer is taken: a page of the newest
//! messages of an open chat, when a newer read of it still runs. The first run
//! numbers the presses of its Copy button the same way, with a counter of its own.

use super::Shell;

/// The number of one operation. A number of this process only: it never
/// leaves it.
/// Numbers are only equal or not: no order, so no answer wins for being newer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Op(u64);

impl Op {
    /// The operation numbered `number`.
    #[must_use]
    pub const fn new(number: u64) -> Self {
        Self(number)
    }

    /// The number, for a test that needs another one.
    #[cfg(test)]
    pub(crate) const fn value(self) -> u64 {
        self.0
    }
}

impl Shell {
    /// This shell with the next operation number taken; gives the number.
    pub(super) fn take_op(&mut self) -> Op {
        let op = Op::new(self.next_op);
        self.next_op = self.next_op.wrapping_add(1);
        op
    }
}
