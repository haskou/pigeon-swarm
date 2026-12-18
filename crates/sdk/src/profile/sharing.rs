// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests that play a second process on the same profile file. The product
//! refuses a second open of a profile file while one is alive; the store's
//! compare-and-swap rules still have to hold when another process writes the
//! same database, so those tests open their second handle inside
//! [`Profile::sharing_the_file`], which skips the lock on this thread only:
//! that handle holds the `SharedLock` of `pigeon_key_protection`, which exists
//! only with its `test-support` feature, stores no raised wrap and removes
//! nothing.

use std::cell::Cell;

use super::Profile;

thread_local! {
    static SHARING: Cell<bool> = const { Cell::new(false) };
}

/// Whether the current thread is inside [`Profile::sharing_the_file`].
pub(super) fn is_on() -> bool {
    SHARING.with(Cell::get)
}

impl Profile {
    /// Runs `open` with the single-open lock skipped on this thread, to make a
    /// second handle on a file that is already open. Test code only.
    pub(crate) fn sharing_the_file<T>(open: impl FnOnce() -> T) -> T {
        let before = SHARING.with(|flag| flag.replace(true));
        let result = open();
        SHARING.with(|flag| flag.set(before));
        result
    }
}
