// SPDX-License-Identifier: AGPL-3.0-only
//! The object id of a history object: hedged, bound to the whole padded
//! plaintext (ADR 0019 section 2.4, ADR 0013 section 3.2 and inventory row 22).
//!
//! ```text
//! R         = 32 fresh bytes from the aborting draw path (an all-zero R aborts)
//! S         = HK, the client hedge key
//! X         = u32 BE len(plaintext) || plaintext
//! context   = format_version || cipher_id || key_version || u64 BE process start (ms) || u64 BE process counter
//! object_id = HKDF-Expand(HKDF-Extract(salt = R, IKM = S || X), domain || 0x00 || context, 32)
//! ```
//!
//! The derivation itself is `random::hedged_pieces` (C1 for a variable-length
//! `X`, which writes the length prefix); this module only chooses the domain and
//! the context. The plaintext is needed in full before the first chunk is sealed:
//! cipher id 1 has no streaming writer (section 2.4).

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use super::error::HistoryError;
use super::{CIPHER_ID, FORMAT_VERSION, KEY_VERSION, OBJECT_ID_LEN};
use crate::clock::{Clock, epoch_millis};
use crate::random;

/// ADR 0013 row 22 / ADR 0019 section 2.4: the registered domain (34 bytes).
const OBJECT_ID_DOMAIN: &[u8] = b"pigeon.random.history-object-id.v1";
/// Length of the `context` of the object id: 3 version bytes and two `u64`.
const CONTEXT_LEN: usize = 3 + 8 + 8;
/// Length of the hedge key `HK` and of `R`.
pub(super) const HEDGE_KEY_LEN: usize = 32;

/// The process-local part of the `context`: the wall-clock start time of the
/// process and a counter, so that a constant `R` still gives distinct ids inside
/// one process and across restarts (ADR 0013 section 3.2, "values made many
/// times carry a counter").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ProcessStamp {
    start_millis: u64,
    counter: u64,
}

impl ProcessStamp {
    /// A stamp with explicit values, for the vector tests.
    #[cfg(test)]
    pub(super) fn from_parts(start_millis: u64, counter: u64) -> Self {
        Self {
            start_millis,
            counter,
        }
    }

    /// The `context` of ADR 0019 section 2.4: format version, cipher id, key
    /// version, then the process start time and the counter, both `u64` BE.
    fn context(self) -> [u8; CONTEXT_LEN] {
        let mut context = [0_u8; CONTEXT_LEN];
        context[..3].copy_from_slice(&[FORMAT_VERSION, CIPHER_ID, KEY_VERSION]);
        context[3..11].copy_from_slice(&self.start_millis.to_be_bytes());
        context[11..].copy_from_slice(&self.counter.to_be_bytes());
        context
    }

    /// The stamp of the next object this process writes (see
    /// [`ProcessState::next_stamp`]).
    ///
    /// # Errors
    ///
    /// [`HistoryError::ClockUnavailable`] if the clock is before 1970 or out of
    /// range on the first call.
    pub(super) fn next(clock: &dyn Clock) -> Result<Self, HistoryError> {
        PROCESS.next_stamp(clock)
    }
}

/// What the process remembers between objects: when it started and how many
/// stamps it handed out. One static for the product; the tests make their own.
pub(super) struct ProcessState {
    start_millis: OnceLock<u64>,
    counter: AtomicU64,
}

/// The state of this process (ADR 0013 section 3.2: the start time and the
/// counter are process-local).
static PROCESS: ProcessState = ProcessState::new();

impl ProcessState {
    /// A state with no start time read yet and the counter at 0.
    pub(super) const fn new() -> Self {
        Self {
            start_millis: OnceLock::new(),
            counter: AtomicU64::new(0),
        }
    }

    /// The next stamp: the start time of the process (read from `clock` once, on
    /// the first call) and the next value of the counter.
    ///
    /// # Errors
    ///
    /// [`HistoryError::ClockUnavailable`] if the clock is before 1970 or out of
    /// range on the first call.
    pub(super) fn next_stamp(&self, clock: &dyn Clock) -> Result<ProcessStamp, HistoryError> {
        let start_millis = if let Some(start) = self.start_millis.get() {
            *start
        } else {
            let now = epoch_millis(clock).map_err(|_| HistoryError::ClockUnavailable)?;
            *self.start_millis.get_or_init(|| now)
        };
        Ok(ProcessStamp {
            start_millis,
            counter: self.counter.fetch_add(1, Ordering::Relaxed),
        })
    }
}

/// A fresh object id for `plaintext`: ADR 0013 section 3.2 through
/// [`random::hedged_pieces`], which draws `R` (an all-zero `R` aborts) and
/// writes `X = u32 BE length ‖ plaintext`.
///
/// # Errors
///
/// [`HistoryError::TooLarge`] if the plaintext length does not fit the `u32`
/// of `X`.
pub(super) fn fresh(
    hedge_key: &[u8; HEDGE_KEY_LEN],
    plaintext: &[u8],
    stamp: ProcessStamp,
) -> Result<[u8; OBJECT_ID_LEN], HistoryError> {
    let mut object_id = [0_u8; OBJECT_ID_LEN];
    random::hedged_pieces(
        OBJECT_ID_DOMAIN,
        hedge_key,
        &[plaintext],
        &[&stamp.context()],
        &mut object_id,
    )
    .map_err(|_| HistoryError::TooLarge)?;
    Ok(object_id)
}

/// The derivation of [`fresh`] with a given `R`, for the vector tests: the
/// fixed `R` of ADR 0019 section 3.
///
/// # Errors
///
/// As [`fresh`].
#[cfg(test)]
pub(super) fn derive(
    r: &[u8; random::BLOCK_LEN],
    hedge_key: &[u8; HEDGE_KEY_LEN],
    plaintext: &[u8],
    stamp: ProcessStamp,
) -> Result<[u8; OBJECT_ID_LEN], HistoryError> {
    random::tests::derive_pieces_with(
        r,
        OBJECT_ID_DOMAIN,
        hedge_key,
        &[plaintext],
        &[&stamp.context()],
    )
    .map_err(|_| HistoryError::TooLarge)
}
