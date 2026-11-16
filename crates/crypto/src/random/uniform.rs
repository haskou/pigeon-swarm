// SPDX-License-Identifier: AGPL-3.0-only
//! A uniform whole number below a bound, drawn from the hedged generator
//! (ADR 0013 section 3.3 rows 32 to 34): the delay before a write-key rotation
//! (spec §4.5.7) and the interval and node of a re-check of the own device
//! list (ADR 0027 O1).
//!
//! Spec §4.5.7 asks for a draw "by rejection sampling, with no modulo bias".
//! A try is one hedged value of 8 bytes (ADR 0013 section 3.2, `S = HK`, `X`
//! empty, `context = start time ‖ counter` of the use's own domain), read as a
//! big-endian `u64` `x`. With the bound `n`, the last `2^64 mod n` values of
//! the `u64` range would make the low residues more likely, so a try that
//! lands there is rejected and the next try draws a fresh `R` with the next
//! counter; any other `x` gives `x mod n`, and every result below `n` has
//! the same chance. A rejected value is never reduced.
//!
//! No cap on the tries: a try is rejected with a chance below 1/2 at any
//! bound, and below 2^-46 at bounds up to 169 201 (the 1 h to 48 h range of
//! the rotation delay, in seconds), so a cap would be a branch that never runs. A generator failure aborts inside the hedged
//! derivation (ADR 0013 sections 3.6 and 3.7) and never reaches this loop.
//!
//! This file draws only through `process_context` and never names the
//! operating system's generator; its content is held by its reviewed digest in
//! `tests/capability_files.txt`, as every child of `random.rs` that draws.

use std::num::NonZeroU64;

use pigeon_platform::clock::Clock;

use super::process_context::{PROCESS, ProcessState};
use crate::error::CryptoError;
use crate::local_protection::RootKey;
use crate::local_protection::hedge_key::HedgeKey;

/// Length of the hedge key `HK` (ADR 0013 section 3.2, row 4).
const HEDGE_KEY_LEN: usize = 32;
/// Bytes of one try: one big-endian `u64` (ADR 0013 rows 32 to 34).
const TRY_LEN: usize = 8;

/// What a uniform draw is for. Closed: each use has its own registered
/// domain (spec §3.13.10, ADR 0013 rows 32 to 34), so no caller passes a
/// string, and the counters of two uses never share a value space. A new use
/// is a new variant, a new ADR row and a new registry row: the `match` in
/// `domain` has no catch-all arm, so a variant without its string does not
/// build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UniformUse {
    /// The delay before a write-key rotation, in whole seconds above the
    /// 1 h floor (spec §4.5.7; ADR 0013 row 32).
    RotationDelay,
    /// The interval to the next re-check of the own device list (ADR 0027
    /// O1; ADR 0013 row 33).
    RecheckInterval,
    /// The node a re-check of the own device list asks (ADR 0027 O1; ADR
    /// 0013 row 34).
    RecheckNode,
}

impl UniformUse {
    /// The registered HKDF info of this use (spec §3.13.10 [A10]).
    const fn domain(self) -> &'static [u8] {
        match self {
            Self::RotationDelay => b"pigeon.random.rotation-delay.v1",
            Self::RecheckInterval => b"pigeon.random.recheck-interval.v1",
            Self::RecheckNode => b"pigeon.random.recheck-node.v1",
        }
    }
}

/// A whole number below `bound`, uniform over `0..bound`, for `purpose`,
/// hedged with `HK`, the client hedge key of the unlocked profile of
/// `root_key` (ADR 0013 section 3.2, rows 32 to 34): the draw stays
/// unpredictable if either the operating system generator or `HK` is good.
///
/// Every try reads the next context of the domain of `purpose` (the process
/// start time, read once from `clock`, and a counter that moves once per try);
/// a try in the rejection zone is drawn again, never reduced. A bound of 1
/// draws one try and returns 0. The caller adds any floor of its range (the
/// 1 h of the rotation delay) to the result.
///
/// # Errors
///
/// [`CryptoError::ClockBeforeEpoch`] or [`CryptoError::Internal`] from the
/// first reading of the clock, and [`CryptoError::Internal`] if `HK` cannot be
/// derived, which a 32-byte output never causes. A generator failure aborts
/// the process instead (ADR 0013 section 3.6).
pub fn uniform_below(
    purpose: UniformUse,
    bound: NonZeroU64,
    root_key: &RootKey,
    clock: &dyn Clock,
) -> Result<u64, CryptoError> {
    let hedge_key = HedgeKey::derive(root_key).map_err(|_| CryptoError::Internal)?;
    uniform_below_in(&PROCESS, purpose, bound, hedge_key.expose(), clock)
}

/// [`uniform_below`] with the process state and the bytes of `HK` given, so a
/// test can use its own counters and the `HK` of the known answers.
fn uniform_below_in(
    state: &ProcessState,
    purpose: UniformUse,
    bound: NonZeroU64,
    hedge_key: &[u8; HEDGE_KEY_LEN],
    clock: &dyn Clock,
) -> Result<u64, CryptoError> {
    let zone = rejection_zone(bound);
    loop {
        let candidate = one_try(state, purpose, hedge_key, clock)?;
        if let Some(drawn) = reduce_or_reject(candidate, bound, zone) {
            return Ok(drawn);
        }
    }
}

/// One try: the next context of the domain of `purpose`, then one hedged
/// value of [`TRY_LEN`] bytes read big-endian.
fn one_try(
    state: &ProcessState,
    purpose: UniformUse,
    hedge_key: &[u8; HEDGE_KEY_LEN],
    clock: &dyn Clock,
) -> Result<u64, CryptoError> {
    let mut bytes = [0_u8; TRY_LEN];
    state.hedged(purpose.domain(), hedge_key, clock, &mut bytes)?;
    Ok(u64::from_be_bytes(bytes))
}

/// How many values at the top of the `u64` range are rejected: `2^64 mod n`,
/// computed as `(2^64 - n) mod n` because `2^64` does not fit a `u64`. Zero
/// when `n` is a power of two.
const fn rejection_zone(bound: NonZeroU64) -> u64 {
    let n = bound.get();
    n.wrapping_neg() % n
}

/// `Some(candidate mod n)` when `candidate` is below the zone, so that the
/// accepted range `0..=u64::MAX - zone` holds a whole number of copies of
/// `0..n`; `None` when it falls in the zone and must be drawn again.
const fn reduce_or_reject(candidate: u64, bound: NonZeroU64, zone: u64) -> Option<u64> {
    if candidate > u64::MAX - zone {
        None
    } else {
        Some(candidate % bound.get())
    }
}

#[cfg(test)]
mod tests;
