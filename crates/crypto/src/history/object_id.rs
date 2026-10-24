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
//! `random::hedged` takes `S` and `X` as fixed-size arrays, which a plaintext of
//! any length is not, so the derivation is written here with the same pieces
//! (`HkdfExtract::input_ikm` fed piece by piece, the PRK wiped at once) and the
//! same `R` source (`random::nonzero_block`, also the hook of the tests that
//! plant `R`). The plaintext is therefore needed in full before the first chunk
//! is sealed: cipher id 1 has no streaming writer (section 2.4).

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use hkdf::HkdfExtract;
use sha2::Sha256;
use zeroize::{Zeroize as _, Zeroizing};

use super::error::HistoryError;
use super::{CIPHER_ID, FORMAT_VERSION, KEY_VERSION, OBJECT_ID_LEN};
use crate::clock::{Clock, epoch_millis};
use crate::random;

/// ADR 0013 row 22 / ADR 0019 section 2.4: the registered domain (34 bytes).
const OBJECT_ID_DOMAIN: &[u8] = b"pigeon.random.history-object-id.v1";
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

/// A fresh object id for `plaintext` (a draw of `R`, then [`derive`]).
///
/// # Errors
///
/// [`HistoryError::TooLarge`] if the plaintext length does not fit the `u32`
/// of `X`, and [`HistoryError::Internal`] if HKDF refuses 32 bytes.
pub(super) fn fresh(
    hedge_key: &[u8; HEDGE_KEY_LEN],
    plaintext: &[u8],
    stamp: ProcessStamp,
) -> Result<[u8; OBJECT_ID_LEN], HistoryError> {
    let mut r = Zeroizing::new([0_u8; random::BLOCK_LEN]);
    random::nonzero_block(&mut r);
    derive(&r, hedge_key, plaintext, stamp)
}

/// The derivation itself, deterministic in its inputs: the vector test calls it
/// with the fixed `R` of ADR 0019 section 3.
///
/// # Errors
///
/// As [`fresh`].
pub(super) fn derive(
    r: &[u8; random::BLOCK_LEN],
    hedge_key: &[u8; HEDGE_KEY_LEN],
    plaintext: &[u8],
    stamp: ProcessStamp,
) -> Result<[u8; OBJECT_ID_LEN], HistoryError> {
    let length = u32::try_from(plaintext.len()).map_err(|_| HistoryError::TooLarge)?;
    let mut extract = HkdfExtract::<Sha256>::new(Some(&r[..]));
    extract.input_ikm(&hedge_key[..]);
    extract.input_ikm(&length.to_be_bytes());
    extract.input_ikm(plaintext);
    let (mut prk, expander) = extract.finalize();
    prk[..].zeroize();
    let context = [FORMAT_VERSION, CIPHER_ID, KEY_VERSION];
    let mut object_id = [0_u8; OBJECT_ID_LEN];
    expander
        .expand_multi_info(
            &[
                OBJECT_ID_DOMAIN,
                &[0x00],
                &context,
                &stamp.start_millis.to_be_bytes(),
                &stamp.counter.to_be_bytes(),
            ],
            &mut object_id,
        )
        .map_err(|_| HistoryError::Internal)?;
    Ok(object_id)
}
