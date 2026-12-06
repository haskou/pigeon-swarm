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

use super::error::HistoryError;
use super::{CIPHER_ID, FORMAT_VERSION, KEY_VERSION, OBJECT_ID_LEN};
use crate::clock::Clock;
use crate::random;
use crate::random::process_context::{self, ProcessContext, ProcessState};

/// ADR 0013 row 22 / ADR 0019 section 2.4: the registered domain (34 bytes).
const OBJECT_ID_DOMAIN: &[u8] = b"pigeon.random.history-object-id.v1";
/// Length of the version bytes that open the `context`.
const VERSIONS_LEN: usize = 3;
/// Length of the `context` of the object id: 3 version bytes and the 16-byte
/// process context (start time and counter, two `u64`).
const CONTEXT_LEN: usize = VERSIONS_LEN + process_context::CONTEXT_LEN;
/// Length of the hedge key `HK` and of `R`.
pub(super) const HEDGE_KEY_LEN: usize = 32;

/// The process state of row 22: the start time and the counter of the history
/// object ids (ADR 0013 section 3.2, "values made many times carry a counter").
/// It is its own static, not `process_context::PROCESS`: spec section 3.16.3
/// lists the rows that share that start time (3, 9, 20, 26, 27 and 32 to 34),
/// and row 22 reads its start time on the first object id it makes.
static OBJECT_ID_PROCESS: ProcessState = ProcessState::new();

/// The process-local part of the `context`: the wall-clock start time of the
/// process and a counter, so that a constant `R` still gives distinct ids inside
/// one process and across restarts (ADR 0013 section 3.2, "values made many
/// times carry a counter"). A [`ProcessContext`] of the object-id domain; this
/// type only adds the version bytes of the history format in front of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ProcessStamp(ProcessContext);

impl ProcessStamp {
    /// A stamp with explicit values, for the vector tests.
    #[cfg(test)]
    pub(super) const fn from_parts(start_millis: u64, counter: u64) -> Self {
        Self(ProcessContext::from_parts(start_millis, counter))
    }

    /// The `context` of ADR 0019 section 2.4: format version, cipher id, key
    /// version, then the process start time and the counter, both `u64` BE.
    fn context(self) -> [u8; CONTEXT_LEN] {
        let mut context = [0_u8; CONTEXT_LEN];
        context[..VERSIONS_LEN].copy_from_slice(&[FORMAT_VERSION, CIPHER_ID, KEY_VERSION]);
        context[VERSIONS_LEN..].copy_from_slice(&self.0.to_bytes());
        context
    }

    /// The stamp of the next object this process writes (see
    /// [`ProcessStamp::next_in`]).
    ///
    /// # Errors
    ///
    /// [`HistoryError::ClockUnavailable`] if the clock is before 1970 or out of
    /// range on the first call.
    pub(super) fn next(clock: &dyn Clock) -> Result<Self, HistoryError> {
        Self::next_in(&OBJECT_ID_PROCESS, clock)
    }

    /// The next stamp of `state`: its start time (read from `clock` once, on
    /// the first call) and the next value of its object-id counter; a failed
    /// clock reading consumes nothing ([`ProcessState::next_context`]).
    ///
    /// # Errors
    ///
    /// [`HistoryError::ClockUnavailable`] if the clock is before 1970 or out of
    /// range on the first call.
    pub(super) fn next_in(state: &ProcessState, clock: &dyn Clock) -> Result<Self, HistoryError> {
        state
            .next_context(OBJECT_ID_DOMAIN, clock)
            .map(Self)
            .map_err(|_| HistoryError::ClockUnavailable)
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
