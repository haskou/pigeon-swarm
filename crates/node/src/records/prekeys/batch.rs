// SPDX-License-Identifier: AGPL-3.0-only
//! The sequence floor and the store of a prekey batch (ADR 0014 section 2.5, "Order
//! for a prekey batch", steps 4 and 5), inside the transaction of the write. The batch
//! arrives already decoded, authorized and signature-checked ([`SignedPrekeyBatch`]).
//!
//! 1. The sequence against the floor of the writer's **key** (`device_floors`, which a
//!    purge keeps): below it, or equal with another body, is `STALE`; equal with the
//!    body of the pool still stored is answered as applied. **Neither path checks a
//!    key form**: the retry was checked when first accepted;
//! 2. only then the key forms and the id range, for a batch that is going to be stored;
//! 3. the pool cap, the duplicate ids and the store, which keeps the count of the keys
//!    not added beside the body digest, so an identical retry answers that count again.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::error::DirectoryError;
use pigeon_crypto::prekey_batch::{SignedPrekeyBatch, VerifiedPrekeyBatch};
use pigeon_crypto::prekeys::MAX_PREKEY_ID;
use rusqlite::Connection;

use super::PrekeyPublishOutcome;
use super::pool::{self, PoolState};
use super::rate::TargetDevice;
use crate::records::RecordStoreError;
use crate::records::device_floors;
use crate::records::refusal::Refusal;

/// Applies the floor, the key forms, the cap and the store to `signed`, which
/// the active holder `writer` of `target` published. `connection` is the open
/// write transaction, which re-read the floor it compares against; the caller
/// commits it only for an outcome that stored something.
///
/// # Errors
/// [`RecordStoreError`] when the database fails or a stored row is corrupt;
/// the caller rolls back.
pub(in crate::records) fn store(
    connection: &Connection,
    target: &TargetDevice,
    writer: &DeviceAuthPublicKey,
    signed: SignedPrekeyBatch,
    pool_size: u32,
) -> Result<PrekeyPublishOutcome, RecordStoreError> {
    let writer_key = writer.serialize();
    // The floor is the key's and is read in this transaction: it is still there
    // after a purge, and no concurrent writer can lower it.
    let floor = device_floors::read(connection, &target.account_id, &writer_key)?.batch_sequence;
    let existing = pool::read_state(connection, target)?;
    // A pool of another key is a purge that lost a race: it is no floor.
    let own_pool = existing.filter(|state| state.writer_key == writer_key);
    if let Some(settled) = settle_against_floor(connection, target, floor, own_pool, &signed)? {
        return Ok(settled);
    }
    let verified = match check_key_forms(signed).and_then(check_id_range) {
        Ok(verified) => verified,
        Err(error) => return Ok(PrekeyPublishOutcome::Refused(Refusal::of(error))),
    };
    if existing.is_some() && own_pool.is_none() {
        pool::delete_keys(connection, target)?;
    }
    let added = add_keys(connection, target, &verified, pool_size)?;
    // The count is kept with the digest: an identical retry answers it again.
    pool::write_state(
        connection,
        target,
        &PoolState {
            writer_key,
            body_digest: *verified.body_digest(),
            rejected: added.rejected,
        },
    )?;
    device_floors::raise_batch_sequence(
        connection,
        &target.account_id,
        &writer_key,
        verified.sequence(),
    )?;
    Ok(PrekeyPublishOutcome::Stored {
        stored: added.stored,
        rejected: added.rejected,
    })
}

/// What a batch added to the pool.
struct Added {
    /// The pool size after the batch.
    stored: u32,
    /// Keys of the batch that were not added.
    rejected: u32,
}

/// The answer for a batch at or below the key's `floor`, or `None` for a batch
/// above it (or a key that never published one).
///
/// A pool of the key without a floor cannot happen (one transaction writes
/// both) and is [`RecordStoreError::CorruptRecord`].
fn settle_against_floor(
    connection: &Connection,
    target: &TargetDevice,
    floor: Option<u64>,
    own_pool: Option<PoolState>,
    signed: &SignedPrekeyBatch,
) -> Result<Option<PrekeyPublishOutcome>, RecordStoreError> {
    let Some(floor) = floor else {
        return if own_pool.is_some() {
            Err(RecordStoreError::CorruptRecord)
        } else {
            Ok(None)
        };
    };
    if signed.sequence() > floor {
        return Ok(None);
    }
    let stored_batch = own_pool
        .filter(|pool| signed.sequence() == floor && pool.body_digest == *signed.body_digest());
    if let Some(pool) = stored_batch {
        return Ok(Some(PrekeyPublishOutcome::Identical {
            stored: pool::len(connection, target)?,
            rejected: pool.rejected,
        }));
    }
    Ok(Some(PrekeyPublishOutcome::Stale { current: floor }))
}

/// Appends the keys of `verified` in order: an id already in the pool, and any
/// key that does not fit under `pool_size`, is counted as rejected and nothing
/// is deleted to make room (ADR 0014 section 2.6 rule 5).
fn add_keys(
    connection: &Connection,
    target: &TargetDevice,
    verified: &VerifiedPrekeyBatch,
    pool_size: u32,
) -> Result<Added, RecordStoreError> {
    let mut stored = pool::len(connection, target)?;
    let mut rejected = 0_u32;
    for prekey in verified.one_time_prekeys() {
        if stored < pool_size && pool::insert_key(connection, target, prekey)? {
            stored += 1;
        } else {
            rejected += 1;
        }
    }
    Ok(Added { stored, rejected })
}

/// Refuses a verified batch that has an id outside `1..=0xFF_FFFF` (ADR 0014
/// section 2.6 rule 4), whole and as `INVALID`: nothing of it is stored and the
/// floor does not move. The bound is `MAX_PREKEY_ID` of `pigeon-crypto`, the
/// value the device draws from. The device signed the ids, so this refuses a
/// device that drew a bad one, not a forgery.
///
/// `SignedPrekeyBatch::check_key_forms` already refuses such an id, so
/// this guard cannot be reached through `pigeon-crypto`: it is defense in depth
/// at the trust boundary, so that no change in that crate can silently let a
/// bad id into the pool.
fn check_id_range(verified: VerifiedPrekeyBatch) -> Result<VerifiedPrekeyBatch, DirectoryError> {
    if ids_in_range(verified.one_time_prekeys().iter().map(|prekey| prekey.id)) {
        Ok(verified)
    } else {
        Err(DirectoryError::InvalidKey)
    }
}

/// Whether every id is in `1..=MAX_PREKEY_ID`; an empty batch is in range.
fn ids_in_range(mut ids: impl Iterator<Item = u32>) -> bool {
    ids.all(|id| (1..=MAX_PREKEY_ID).contains(&id))
}

/// The key-form check of a batch that will be stored: the expensive part of its
/// structure (100 point decompressions). The one call site of the node, so a
/// test can count the batches that reach it.
fn check_key_forms(signed: SignedPrekeyBatch) -> Result<VerifiedPrekeyBatch, DirectoryError> {
    #[cfg(test)]
    key_form_checks::record();
    signed.check_key_forms()
}

/// The counting seam of the tests: how many batches reached the key-form check
/// on this thread (the store runs on the thread of its caller).
#[cfg(test)]
pub(in crate::records) mod key_form_checks {
    use std::cell::Cell;

    thread_local! {
        static CHECKS: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn record() {
        CHECKS.with(|checks| checks.set(checks.get() + 1));
    }

    /// Batches that reached the key-form check on this thread so far.
    pub(in crate::records) fn count() -> usize {
        CHECKS.with(Cell::get)
    }
}

#[cfg(test)]
mod range_tests {
    use super::{MAX_PREKEY_ID, ids_in_range};

    #[test]
    fn the_lowest_and_the_highest_id_are_in_range() {
        assert!(ids_in_range([1, MAX_PREKEY_ID].into_iter()));
    }

    #[test]
    fn zero_is_out_of_range() {
        assert!(!ids_in_range([0].into_iter()));
    }

    #[test]
    fn one_above_the_highest_id_is_out_of_range() {
        assert!(!ids_in_range([MAX_PREKEY_ID + 1].into_iter()));
    }

    #[test]
    fn one_bad_id_among_good_ones_refuses_all() {
        assert!(!ids_in_range([5, 0, 7].into_iter()));
    }

    #[test]
    fn no_ids_are_in_range() {
        assert!(ids_in_range(std::iter::empty()));
    }
}
