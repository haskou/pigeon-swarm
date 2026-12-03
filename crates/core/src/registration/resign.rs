// SPDX-License-Identifier: AGPL-3.0-only
//! The numbers a re-sign signs after a node answered `STALE` (ADR 0014 sections
//! 2.6 rule (b) and 2.9; section 8, decision row "Re-sign window and
//! publication exits: values"), and the counter of what the device signed
//! ([`SignedFloor`], in `signed_floor`).
//!
//! The floor a node reports is a hint, not a value to adopt: the device signs
//! at `max(own, reported) + 1` only when `reported <= own + 1 024`
//! ([`RESIGN_WINDOW`]), and the largest `u64` is never signed. [`decide`] is
//! the one place of this rule; it reads no store, no clock and no key, and it
//! names the first reason that leaves nothing to sign ([`ResignRefusal`]). The
//! caller maps the refusal to its node fault and writes nothing for it.

mod signed_floor;

pub use signed_floor::{FIRST_SIGNED, SignedFloor, SignedFloorError};

/// How far above the highest number the device signed a node may report and
/// still be believed (ADR 0014 section 8, decision row "Re-sign window
/// and publication exits: values": 1 024 above own).
pub const RESIGN_WINDOW: u64 = 1_024;

/// Why a `STALE` answer cannot be answered by a signature of this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ResignRefusal {
    /// The floor the node reported is more than the window above the highest
    /// number signed, and the numbers above both exist.
    #[error("the reported floor is beyond the re-sign window")]
    BeyondWindow,
    /// The answer reported no floor, which only a faulty node does.
    #[error("the answer reported no floor")]
    NoCurrentReported,
    /// There is no number above the floor to sign.
    #[error("there is no number above the floor to sign")]
    NoSuccessor,
}

/// Which message a node answered `STALE`, with the floor it reported (`None`
/// when the answer carried none, which only a faulty node gives).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stale {
    /// The bundle was answered `STALE`.
    Bundle(Option<u64>),
    /// The batch was answered `STALE`.
    Batch(Option<u64>),
}

/// The floor a `STALE` answer reported, `None` when the answer carried none
/// (which only a faulty node gives, since the wire requires one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reported(pub Option<u64>);

/// The numbers a re-sign signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Numbers {
    /// The new bundle version, or `None` when the bundle is kept.
    pub bundle_version: Option<u64>,
    /// The sequence of the new batch.
    pub batch_sequence: u64,
}

/// The number above `highest`, or `None` when there is none to sign: the
/// largest `u64` is never signed (ADR 0014 section 2.9, no successor).
#[must_use]
pub const fn successor(highest: u64) -> Option<u64> {
    match highest.checked_add(1) {
        Some(next) if next != u64::MAX => Some(next),
        _ => None,
    }
}

/// The number to sign after a node reported `reported` with `own` the highest
/// signed: `max(own, reported) + 1`, only when `reported <= own + 1 024`.
///
/// # Errors
/// [`ResignRefusal::NoCurrentReported`] without a floor;
/// [`ResignRefusal::NoSuccessor`] when the window or the number above does not
/// exist; [`ResignRefusal::BeyondWindow`] above the window.
pub fn after_stale(own: u64, reported: Option<u64>) -> Result<u64, ResignRefusal> {
    let reported = reported.ok_or(ResignRefusal::NoCurrentReported)?;
    let window_end = own
        .checked_add(RESIGN_WINDOW)
        .ok_or(ResignRefusal::NoSuccessor)?;
    if reported > window_end {
        return Err(ResignRefusal::BeyondWindow);
    }
    successor(own.max(reported)).ok_or(ResignRefusal::NoSuccessor)
}

/// The numbers after a `STALE` answer to the bundle: the bundle above the floor
/// the node reported, and the batch one above the highest sequence signed. A
/// batch with no successor is [`ResignRefusal::NoSuccessor`], whatever the
/// floor.
///
/// # Errors
/// As [`after_stale`], for the bundle; [`ResignRefusal::NoSuccessor`]
/// when the batch sequence has none.
pub fn bundle_numbers(own: SignedFloor, reported: Option<u64>) -> Result<Numbers, ResignRefusal> {
    match (
        after_stale(own.bundle_version, reported),
        successor(own.batch_sequence),
    ) {
        (Ok(version), Some(sequence)) => Ok(Numbers {
            bundle_version: Some(version),
            batch_sequence: sequence,
        }),
        (Err(ResignRefusal::NoCurrentReported), _) => Err(ResignRefusal::NoCurrentReported),
        (Err(ResignRefusal::BeyondWindow), Some(_)) => Err(ResignRefusal::BeyondWindow),
        _ => Err(ResignRefusal::NoSuccessor),
    }
}

/// The numbers of a re-sign from the floor of the device and the answer, or the
/// reason there is none to sign. A `STALE` answer to the batch keeps the
/// bundle.
///
/// # Errors
/// As [`bundle_numbers`] for a bundle answer and as [`after_stale`] over the
/// batch sequence for a batch answer.
pub fn decide(own: SignedFloor, stale: Stale) -> Result<Numbers, ResignRefusal> {
    match stale {
        Stale::Bundle(reported) => bundle_numbers(own, reported),
        Stale::Batch(reported) => {
            after_stale(own.batch_sequence, reported).map(|sequence| Numbers {
                bundle_version: None,
                batch_sequence: sequence,
            })
        }
    }
}

#[cfg(test)]
mod tests;
