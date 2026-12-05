// SPDX-License-Identifier: AGPL-3.0-only
//! The process context of a hedged value that a device makes many times (ADR
//! 0013 section 3.2, "values made many times carry a counter"; rows 3, 9, 20,
//! 26, 27, 32 to 34 and 36): the process start time (`u64` BE milliseconds, read
//! once through the `pigeon_platform::clock` port) and a per-domain process
//! counter (`u64` BE).
//!
//! So a constant `R` still gives distinct values inside one process and across
//! restarts: two profiles of one account from one seed, or a linking retry,
//! never repeat a root key or a device key even when the generator repeats `R`.
//! One helper serves every row; the tries of `random::uniform` move the counter
//! once per try. The history object id (row 22) uses the same type through its
//! own state. Residual risk R4 (a VM resumed twice repeats the context too)
//! stays named in ADR 0013 section 6. The rows: ADR 0013 section 3.9,
//! `random/process_context.rs`.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use pigeon_platform::clock::Clock;

use crate::clock::epoch_millis;
use crate::error::CryptoError;

/// Length of the encoded context: `u64` BE start time ‖ `u64` BE counter.
pub(crate) const CONTEXT_LEN: usize = 16;

/// What the process remembers between hedged values: when it first made one
/// and, for each domain, how many it made. One static for the rows that share
/// one start time ([`PROCESS`]), one for row 22 (`history::object_id`); the
/// tests make their own.
pub(crate) struct ProcessState {
    start_millis: OnceLock<u64>,
    /// One counter per domain string, so the counters of two rows never share
    /// a value space (ADR 0013 rows 3, 9, 20, 26, 27, 32 to 34 and 36 each
    /// count their own).
    counters: Mutex<BTreeMap<&'static [u8], u64>>,
}

/// The state of this process.
pub(crate) static PROCESS: ProcessState = ProcessState::new();

impl ProcessState {
    /// A state with no start time read yet and every counter at 0.
    pub(crate) const fn new() -> Self {
        Self {
            start_millis: OnceLock::new(),
            counters: Mutex::new(BTreeMap::new()),
        }
    }

    /// The context of the next value of `domain`: the start time of the
    /// process (read from `clock` once, on the first call of any domain) and
    /// the next value of the counter of `domain`.
    ///
    /// The counter advances only when the start time could be read, so a
    /// failed clock reading consumes nothing.
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBeforeEpoch`] or [`CryptoError::Internal`] when the
    /// first reading of the clock fails.
    pub(crate) fn next_context(
        &self,
        domain: &'static [u8],
        clock: &dyn Clock,
    ) -> Result<ProcessContext, CryptoError> {
        let start_millis = if let Some(start) = self.start_millis.get() {
            *start
        } else {
            let now = epoch_millis(clock)?;
            *self.start_millis.get_or_init(|| now)
        };
        let mut counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
        let counter = counters.entry(domain).or_insert(0);
        let current = *counter;
        // Reaching 2^64 values in one process is not possible; the wrap only
        // keeps the function total.
        *counter = current.wrapping_add(1);
        Ok(ProcessContext {
            start_millis,
            counter: current,
        })
    }

    /// Writes the hedged value of `domain` for the secret `secret` into
    /// `output`: draws the next context of `domain` and derives with it
    /// ([`hedged_with_context`]). Rows 9, 20, 26, 27, 32 to 34 and 36 use this
    /// entry (rows 32 to 34 and 36 once per try); row 3 draws the context first
    /// because its secret lives in `Seed`.
    ///
    /// # Errors
    ///
    /// As [`ProcessState::next_context`]. A generator failure aborts the
    /// process instead (ADR 0013 section 3.6).
    pub(crate) fn hedged<const S: usize, const L: usize>(
        &self,
        domain: &'static [u8],
        secret: &[u8; S],
        clock: &dyn Clock,
        output: &mut [u8; L],
    ) -> Result<(), CryptoError> {
        let context = self.next_context(domain, clock)?;
        hedged_with_context(domain, secret, context, output);
        Ok(())
    }
}

/// The `context` of a hedged value (ADR 0013 rows 3, 9, 20, 26, 27, 32, 33 and
/// 34): the process start time and a per-domain process counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProcessContext {
    start_millis: u64,
    counter: u64,
}

impl ProcessContext {
    /// `u64` BE start time followed by `u64` BE counter: 16 fixed-length bytes,
    /// one encoding per value (ADR 0013 section 3.2, "Canonical inputs").
    pub(crate) fn to_bytes(self) -> [u8; CONTEXT_LEN] {
        let mut bytes = [0_u8; CONTEXT_LEN];
        bytes[..8].copy_from_slice(&self.start_millis.to_be_bytes());
        bytes[8..].copy_from_slice(&self.counter.to_be_bytes());
        bytes
    }

    /// A context with the given parts, for the tests that pin the layout.
    #[cfg(test)]
    pub(crate) const fn from_parts(start_millis: u64, counter: u64) -> Self {
        Self {
            start_millis,
            counter,
        }
    }

    /// The parts, for the tests.
    #[cfg(test)]
    pub(crate) const fn parts(self) -> (u64, u64) {
        (self.start_millis, self.counter)
    }
}

/// The hedged derivation of ADR 0013 section 3.2 with `S = secret`, no `X`
/// and `context = start time ‖ counter`, written into `output`. The one place
/// that puts a [`ProcessContext`] into the `info` of the derivation for the
/// rows of [`PROCESS`]; row 22 prefixes its versions (`history::object_id`).
pub(crate) fn hedged_with_context<const S: usize, const L: usize>(
    domain: &[u8],
    secret: &[u8; S],
    context: ProcessContext,
    output: &mut [u8; L],
) {
    super::hedged(domain, secret, &[], &[&context.to_bytes()], output);
}

#[cfg(test)]
mod tests;
