// SPDX-License-Identifier: AGPL-3.0-only
//! The sequence floor and the store of a prekey batch (ADR 0014 section 2.5,
//! "Order for a prekey batch", steps 4 and 5; card PS-330), inside the
//! transaction of the write.
//!
//! The batch arrives here already decoded, authorized and signature-checked
//! ([`SignedPrekeyBatch`]); it holds no key in a form that was checked. This
//! module orders what is left:
//!
//! 1. the sequence against the floor of the writer's **key** (`device_floors`,
//!    which a purge keeps): below it, or equal with another body, is `STALE`;
//!    equal with the body of the pool that is still stored is answered as
//!    applied. After a purge no body is stored, so an equal sequence is
//!    `STALE`. **Neither path checks a key form**: the identical retry was
//!    checked when it was first accepted, and a stale batch is never
//!    stored;
//! 2. only then the key forms and the id range, for a batch that is going to
//!    be stored;
//! 3. the pool cap, the duplicate ids and the store.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::error::DirectoryError;
use pigeon_crypto::prekey_batch::{SignedPrekeyBatch, VerifiedPrekeyBatch};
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
    pool::write_state(
        connection,
        target,
        &PoolState {
            writer_key,
            body_digest: *verified.body_digest(),
        },
    )?;
    device_floors::raise_batch_sequence(
        connection,
        &target.account_id,
        &writer_key,
        verified.sequence(),
    )?;
    add_keys(connection, target, &verified, pool_size)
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
    let retry_of_stored_batch = signed.sequence() == floor
        && own_pool.is_some_and(|pool| pool.body_digest == *signed.body_digest());
    if retry_of_stored_batch {
        return Ok(Some(PrekeyPublishOutcome::Identical {
            stored: pool::len(connection, target)?,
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
) -> Result<PrekeyPublishOutcome, RecordStoreError> {
    let mut stored = pool::len(connection, target)?;
    let mut rejected = 0_u32;
    for prekey in verified.one_time_prekeys() {
        if stored < pool_size && pool::insert_key(connection, target, prekey)? {
            stored += 1;
        } else {
            rejected += 1;
        }
    }
    Ok(PrekeyPublishOutcome::Stored { stored, rejected })
}

/// The highest one-time prekey id a device draws: `0xFF_FFFF`, the 24-bit range
/// of ADR 0014 section 2.6 rule 4 (`MAX_PREKEY_ID` in `pigeon-crypto`, which
/// keeps it private). The rule states only the 24-bit range; the lower bound 1
/// comes from the device generator, which draws from `1..=MAX_PREKEY_ID`
/// (`generate_one_time_prekeys` in `crates/crypto/src/prekey_batch.rs`).
const MAX_ONE_TIME_PREKEY_ID: u32 = 0x00FF_FFFF;

/// Refuses a verified batch that has an id outside `1..=0xFF_FFFF` (ADR 0014
/// section 2.6 rule 4), whole and as `INVALID`: nothing of it is stored and the
/// floor does not move. `SignedPrekeyBatch` gives the keys out only through
/// the key-form check, so this runs right after it, before any write. The
/// device signed the ids, so this refuses a device that drew a bad one, not a
/// forgery.
fn check_id_range(verified: VerifiedPrekeyBatch) -> Result<VerifiedPrekeyBatch, DirectoryError> {
    let in_range = |id: u32| (1..=MAX_ONE_TIME_PREKEY_ID).contains(&id);
    if verified
        .one_time_prekeys()
        .iter()
        .all(|prekey| in_range(prekey.id))
    {
        Ok(verified)
    } else {
        Err(DirectoryError::InvalidKey)
    }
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
