// SPDX-License-Identifier: AGPL-3.0-only
//! A budget of bytes in flight (PS-596, ADR 0021 section 2.14, holder
//! SL-HOLD-PS596 H1; PS-1215, holder SL-HOLD-PS1215 P5): the one ledger that
//! bounds how much memory the requests of `/pigeon/mailbox/1` and
//! `/pigeon/directory/0` and their answers hold at once. Both protocols use this
//! type and no other, so there is one rule of release to read.
//!
//! A [`ByteBudget`] is a capacity and a count of bytes that are reserved. A
//! reserve is taken with [`ByteBudget::try_acquire`], which never waits and
//! never grants more than is free, and it is held by a [`Reserve`] that returns
//! its bytes to the budget when it is dropped. **Drop is the only release**:
//! there is no release call, no map from request to reserve and no way to copy
//! a reserve, so a reserve cannot be returned twice, and one that is dropped
//! because a future was dropped (a timeout, a reset, a closed connection) is
//! returned exactly like one that was dropped on purpose.

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// A capacity of bytes and the bytes of it that are reserved.
#[derive(Debug)]
pub struct ByteBudget {
    capacity: u64,
    reserved: AtomicU64,
}

impl ByteBudget {
    /// A budget of `capacity` bytes, all free. A budget of 0 grants nothing:
    /// the node refuses it at start-up (for example `--mailbox-read-budget-mib`
    /// or `--directory-read-budget-mib`), and this type fails closed if it ever
    /// gets one.
    #[must_use]
    pub fn new(capacity: u64) -> Arc<Self> {
        Arc::new(Self {
            capacity,
            reserved: AtomicU64::new(0),
        })
    }

    /// The bytes that are not reserved right now.
    #[must_use]
    pub fn free(&self) -> u64 {
        self.capacity
            .saturating_sub(self.reserved.load(Ordering::Acquire))
    }

    /// Reserves `bytes`, or returns `None` when fewer than `bytes` are free.
    /// Never waits. `None` too for 0 bytes (a request that reserves nothing is
    /// a bug, not a free request) and for a count that does not fit the
    /// counter: fail closed, never "no limit". The sum is checked, so it cannot
    /// wrap past the capacity.
    #[must_use]
    pub fn try_acquire(self: &Arc<Self>, bytes: usize) -> Option<Reserve> {
        let bytes = u64::try_from(bytes).ok().filter(|bytes| *bytes > 0)?;
        self.reserved
            .try_update(Ordering::AcqRel, Ordering::Acquire, |reserved| {
                reserved
                    .checked_add(bytes)
                    .filter(|total| *total <= self.capacity)
            })
            .ok()?;
        Some(Reserve {
            budget: Arc::clone(self),
            bytes,
        })
    }
}

/// Bytes taken from a [`ByteBudget`]; they go back when this is dropped. Not
/// `Clone`, so one reserve is released once.
#[must_use = "a reserve that is dropped at once returns its bytes at once"]
pub struct Reserve {
    budget: Arc<ByteBudget>,
    bytes: u64,
}

impl Reserve {
    /// The bytes this reserve holds.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl fmt::Debug for Reserve {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Reserve")
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

impl Drop for Reserve {
    fn drop(&mut self) {
        // Cannot underflow: `try_acquire` added exactly these bytes.
        self.budget.reserved.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}
