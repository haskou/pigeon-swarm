// SPDX-License-Identifier: AGPL-3.0-only
//! The record of the mailbox write-key rotation that an own-device revocation
//! starts (ADR 0027 section 2.8; ADR 0021 section 2.6, "When the rotation
//! runs"; spec section 4.5.7): per own mailbox, the keys a rotation has been
//! done for and the rounds that wait for their deadline. The rules are
//! `pigeon_core::rotation::rounds`; this module keeps the one record,
//! `own.rotation_mark.v1`, replaced in place (`record.rs`, ADR 0021 section
//! 2.6.3), and the two calls that touch it.
//!
//! [`read_in`] gives the rules the record as it is in the transaction;
//! [`apply_in`] is the only writer: it takes the [`RoundVerdict`] of a rule,
//! requires the stored bytes to be the bytes the verdict was decided from
//! ([`OwnDeviceError::RotationMarkChanged`], nothing written), replaces only
//! the schedules of its subjects and writes by compare-and-swap. The caller
//! reads, decides and applies in one transaction; the join runs in the
//! transaction that commits the observed transition (ADR 0027 section 2.8,
//! point 1), so a crash cannot leave a revocation without its mark. The
//! read-only [`unfinished`] lists the networks with a round that is not
//! completed.

use pigeon_core::rotation::rounds::{RoundRead, RoundRefusal, RoundVerdict};
use pigeon_proto::identity_records::NetworkId;

use crate::database::{Database, Transaction};
use crate::error::{OwnDeviceError, StoreError};

pub use self::record::RotationMark;

mod record;

/// The name of the record in the database.
const RECORD_NAME: &str = "own.rotation_mark.v1";

/// A refusal of a rule is the error of the record it names.
impl From<RoundRefusal> for StoreError {
    fn from(refusal: RoundRefusal) -> Self {
        Self::OwnDevice(match refusal {
            RoundRefusal::Full => OwnDeviceError::RotationMarkFull,
            RoundRefusal::DeadlineInvalid => OwnDeviceError::RotationDeadlineInvalid,
            RoundRefusal::Unknown => OwnDeviceError::RotationRoundUnknown,
            RoundRefusal::LinkRefused => OwnDeviceError::RotationLinkRefused,
            RoundRefusal::Malformed(_) => OwnDeviceError::RotationMarkMalformed,
        })
    }
}

/// The stored schedule, or `None` when no rotation was ever pending.
///
/// # Errors
///
/// [`OwnDeviceError::RotationMarkMalformed`] for a record that is not exactly
/// what this module writes (nothing is rewritten over it),
/// [`StoreError::BackendFault`].
pub fn load(database: &Database) -> Result<Option<RotationMark>, StoreError> {
    database
        .get(RECORD_NAME)?
        .map(|record| RotationMark::decode(&record))
        .transpose()
}

/// The networks of `mailboxes` (the networks that still hold an own mailbox)
/// whose schedule holds a round that is not completed, pending or sealed, in
/// ascending byte order: the rotations that are not finished.
///
/// It only reads and decides nothing: it takes no transaction and it needs no
/// clock, so a listing can show the state without starting a rotation or
/// moving a deadline.
///
/// # Errors
///
/// [`OwnDeviceError::RotationMarkMalformed`] for a stored record that is not
/// canonical; [`StoreError::BackendFault`].
pub fn unfinished(
    database: &Database,
    mailboxes: &[NetworkId],
) -> Result<Vec<NetworkId>, StoreError> {
    Ok(load(database)?.map_or_else(Vec::new, |mark| {
        mark.networks()
            .filter(|network| {
                mailboxes.contains(network)
                    && mark
                        .mailbox(network)
                        .is_some_and(|schedule| !schedule.rounds().is_empty())
            })
            .cloned()
            .collect()
    }))
}

/// The record as `transaction` sees it: its bytes and the schedule of every
/// network in it, or the absent read. This is what every rule decides from; the
/// verdict is applied in the same transaction.
///
/// # Errors
///
/// [`OwnDeviceError::RotationMarkMalformed`] for a stored record that is not
/// canonical (nothing is decided from it, nothing is written over it);
/// [`StoreError::BackendFault`].
pub fn read_in(transaction: &Transaction<'_>) -> Result<RoundRead, StoreError> {
    match transaction.get(RECORD_NAME)? {
        None => Ok(RoundRead::absent()),
        Some(stored) => RoundRead::stored(stored.to_vec(), |bytes| {
            RotationMark::decode(bytes).map(RotationMark::into_schedules)
        }),
    }
}

/// Applies `verdict` inside `transaction`: the schedules of its subjects are
/// replaced and every other schedule of the record stays as it is, with the
/// other writes of the transaction or not at all. No network is named here: the
/// subjects are the ones the verdict changes.
///
/// # Errors
///
/// [`OwnDeviceError::RotationMarkChanged`] when the record is not the bytes
/// the verdict was decided from, or changes before the write (read and decide
/// again; nothing was written); [`OwnDeviceError::RotationMarkMalformed`];
/// [`StoreError::BackendFault`]. The caller returns an error from its closure,
/// which rolls the transaction back.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the verdict is consumed so one decision writes once (tests/verdict_ui)"
)]
pub fn apply_in(transaction: &Transaction<'_>, verdict: RoundVerdict) -> Result<(), StoreError> {
    let stored = transaction.get(RECORD_NAME)?;
    let held = stored.as_ref().map(|record| record.as_slice());
    if held != verdict.read_bytes() {
        return Err(changed());
    }
    let mut mark = held
        .map(RotationMark::decode)
        .transpose()?
        .unwrap_or_default();
    for (network, schedule) in verdict.next_schedules() {
        mark.put(network.clone(), schedule.clone());
    }
    write(transaction, held, &mark)
}

fn changed() -> StoreError {
    StoreError::OwnDevice(OwnDeviceError::RotationMarkChanged)
}

/// Stores `mark` over `held` (the record as it was read, `None` when there was
/// none) by compare-and-swap. A lost swap is an error, which the caller returns
/// from its closure so the transaction rolls back.
fn write(
    transaction: &Transaction<'_>,
    held: Option<&[u8]>,
    mark: &RotationMark,
) -> Result<(), StoreError> {
    let encoded = mark.encode();
    let written = match held {
        None => transaction.put_if_absent(RECORD_NAME, &encoded)?,
        Some(held) => transaction.replace_if(RECORD_NAME, held, &encoded)?,
    };
    if written { Ok(()) } else { Err(changed()) }
}

#[cfg(test)]
mod tests;
