// SPDX-License-Identifier: AGPL-3.0-only
//! The schedule of the mailbox write-key rotation that an own-device
//! revocation starts (ADR 0027 section 2.8; ADR 0021 section 2.6, "When the
//! rotation runs"; spec section 4.5.7): per own mailbox, the keys a rotation
//! has been done for and the rounds that wait for their deadline. The rotation
//! itself (PS-808) sends and registers; this module only stores and decides.
//!
//! The schedule is written from an [`ObservedTransition`] only, in the
//! transaction that commits it (ADR 0027 section 2.8, point 1): the two writers
//! of the observed set start the rotation there, so a crash cannot leave a
//! revocation recorded without its mark, and a draw that fails leaves neither.
//! The caller gives the keys the transition newly revoked, minus the own key
//! (a device whose own key is revoked rotates nothing), the own mailboxes, the
//! time and the draw of a deadline; this module decides which mailbox needs a
//! new round and which key is new, by comparing the keys, never list versions
//! (`rounds.rs` holds the rules).
//!
//! Three calls, all inside a transaction:
//!
//! - [`join_in`] writes the keys of a revocation and a deadline per mailbox
//!   that needs one;
//! - [`due_in`] answers which rounds are due now and which keys each covers:
//!   it first clamps a clock that was set back and stores that, then seals the
//!   rounds that are due, which is the start of their rotation;
//! - [`complete_in`] (and [`complete`]) moves the keys of one sealed round into
//!   the rotated-for set and removes the round.
//!
//! One record, `own.rotation_mark.v1`, replaced in place (there is no older
//! layout to read): see `record.rs` for its bytes and what [`load`] refuses.
//!
//! [`ObservedTransition`]: pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use std::collections::BTreeSet;

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::{MAX_DEVICE_ENTRIES, MAX_NETWORKS, NetworkId};

use crate::database::{Database, Transaction};
use crate::error::{OwnDeviceError, StoreError};

pub use self::record::{MailboxSchedule, RotationMark, Round};
pub use self::rounds::DueRound;

mod record;
mod rounds;

/// The name of the record in the database.
const RECORD_NAME: &str = "own.rotation_mark.v1";

/// The stored schedule, or `None` when no rotation was ever pending.
///
/// # Errors
///
/// [`OwnDeviceError::RotationMarkMalformed`] for a record that is not exactly
/// what this module writes (nothing is rewritten over it), [`StoreError::Sqlite`].
pub fn load(database: &Database) -> Result<Option<RotationMark>, StoreError> {
    database
        .get(RECORD_NAME)?
        .map(|record| RotationMark::decode(&record))
        .transpose()
}

/// Joins the keys of a revocation into the schedule of every mailbox in
/// `mailboxes`, learned at `now` (whole seconds; `maximum` is the maximum of the
/// delay setting), inside the transaction that commits the observed transition
/// they come from (ADR 0027 section 2.8). Returns whether the record changed.
///
/// `revoked` holds the keys the transition newly revoked, without the own key.
/// A mailbox that already holds a key (as rotated for or in a round) takes
/// nothing for it, so a replayed list, or a list whose keys are all known,
/// writes nothing. A mailbox with a new key first gets the clamp of a clock that
/// was set back (see [`due_in`]), so no round is appended before one written
/// earlier and the record stays canonical; it then joins the key into its open
/// round with no draw, or, when it has none, seals the last round and starts a new one:
/// `deadline_of` is called once for that mailbox, in ascending network order,
/// and returns the deadline of the new round as a time in whole seconds.
///
/// # Errors
///
/// The error of `deadline_of`; [`OwnDeviceError::RotationDeadlineInvalid`] for a
/// deadline that is not later than `now`; [`OwnDeviceError::RotationMarkFull`]
/// for more than `MAX_NETWORKS` mailboxes or more than `MAX_DEVICE_ENTRIES`
/// keys in one; [`OwnDeviceError::RotationMarkMalformed`] for a stored record
/// that is not canonical; [`OwnDeviceError::RotationMarkChanged`] when the
/// stored record changed between the read and the write. The caller returns an
/// error from its closure, which rolls the transaction back.
pub fn join_in<E: From<StoreError>>(
    transaction: &Transaction<'_>,
    (revoked, mailboxes): (&[DeviceAuthPublicKey], &[NetworkId]),
    (now, maximum): (u64, u64),
    mut deadline_of: impl FnMut(&NetworkId) -> Result<u64, E>,
) -> Result<bool, E> {
    if revoked.is_empty() {
        return Ok(false);
    }
    let networks: BTreeSet<&NetworkId> = mailboxes.iter().collect();
    if networks.len() > MAX_NETWORKS {
        return Err(full().into());
    }
    let stored = transaction.get(RECORD_NAME)?;
    let held = stored.as_ref().map(|record| record.as_slice());
    let before = decode_stored(held)?;
    let mut after = before.clone();
    for network in networks {
        let mut schedule = after.mailboxes.remove(network).unwrap_or_default();
        let fresh: Vec<DeviceAuthPublicKey> = revoked
            .iter()
            .filter(|key| !schedule.knows(key))
            .copied()
            .collect();
        if !fresh.is_empty() {
            schedule.join(fresh, (now, maximum), || deadline_of(network))?;
        }
        if schedule.key_count() > MAX_DEVICE_ENTRIES {
            return Err(full().into());
        }
        after.mailboxes.insert(network.clone(), schedule);
    }
    if after == before {
        return Ok(false);
    }
    if after.mailboxes.len() > MAX_NETWORKS {
        return Err(full().into());
    }
    write(transaction, held, &after)?;
    Ok(true)
}

/// The rounds due at `now` (whole seconds), in one transaction, for the
/// mailboxes in `mailboxes` (the networks that still hold an own mailbox):
/// every round of the mailbox that is sealed, with the keys it covers.
///
/// First the clamp: every round written after `now` (a clock set back) gets
/// `now` as its time of writing and a deadline of at most `now + maximum`
/// (the maximum of the setting, in whole seconds), and that is stored. Then
/// the rounds whose deadline is not later than `now` are sealed, which is the
/// start of their rotation: a sealed round never takes another key. A round
/// sealed by an earlier call and not completed is returned again.
///
/// # Errors
///
/// [`OwnDeviceError::RotationMarkMalformed`] for a stored record that is not
/// canonical; [`OwnDeviceError::RotationMarkChanged`] when it changed between
/// the read and the write; [`StoreError::Sqlite`].
pub fn due_in(
    transaction: &Transaction<'_>,
    mailboxes: &[NetworkId],
    (now, maximum): (u64, u64),
) -> Result<Vec<DueRound>, StoreError> {
    let stored = transaction.get(RECORD_NAME)?;
    let Some(record) = stored.as_ref().map(|record| record.as_slice()) else {
        return Ok(Vec::new());
    };
    let before = RotationMark::decode(record)?;
    let mut after = before.clone();
    let mut due = Vec::new();
    for (network, schedule) in &mut after.mailboxes {
        schedule.clamp(now, maximum);
        if mailboxes.contains(network) {
            due.extend(
                schedule
                    .seal_due(now)
                    .into_iter()
                    .map(|keys| DueRound::new(network.clone(), keys)),
            );
        }
    }
    if after != before {
        write(transaction, Some(record), &after)?;
    }
    Ok(due)
}

/// Completes `round` inside `transaction`: its keys become rotated for and the
/// round goes, with the other writes of the transaction (PS-808 commits it with
/// its outbox queue) or not at all.
///
/// # Errors
///
/// [`OwnDeviceError::RotationRoundUnknown`] when the mailbox has no sealed round
/// that covers exactly those keys (one already completed, or never sealed);
/// [`OwnDeviceError::RotationMarkMalformed`], [`OwnDeviceError::RotationMarkChanged`],
/// [`StoreError::Sqlite`].
pub fn complete_in(transaction: &Transaction<'_>, round: &DueRound) -> Result<(), StoreError> {
    let unknown = || StoreError::OwnDevice(OwnDeviceError::RotationRoundUnknown);
    let stored = transaction.get(RECORD_NAME)?.ok_or_else(unknown)?;
    let mut mark = RotationMark::decode(&stored)?;
    mark.mailboxes
        .get_mut(round.network())
        .ok_or_else(unknown)?
        .complete(round.key_set())?;
    write(transaction, Some(&stored), &mark)
}

/// As [`complete_in`], in a transaction of its own.
///
/// # Errors
///
/// As [`complete_in`].
pub fn complete(database: &Database, round: &DueRound) -> Result<(), StoreError> {
    database.transaction(|transaction| complete_in(transaction, round))
}

fn full() -> StoreError {
    StoreError::OwnDevice(OwnDeviceError::RotationMarkFull)
}

fn decode_stored(stored: Option<&[u8]>) -> Result<RotationMark, StoreError> {
    stored
        .map(RotationMark::decode)
        .transpose()
        .map(Option::unwrap_or_default)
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
    if written {
        Ok(())
    } else {
        Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkChanged))
    }
}

#[cfg(test)]
mod tests;
