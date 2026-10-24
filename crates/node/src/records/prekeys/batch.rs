// SPDX-License-Identifier: AGPL-3.0-only
//! The sequence floor and the store of a prekey batch (ADR 0014 section 2.5,
//! "Order for a prekey batch", steps 4 and 5; card PS-330), inside the
//! transaction of the write.
//!
//! The batch arrives here already decoded, authorized and signature-checked
//! ([`SignedPrekeyBatch`]); it holds no key in a form that was checked. This
//! module orders what is left:
//!
//! 1. the sequence against the floor of the writer's pool: below it, or equal
//!    with another body, is `STALE`; equal with the byte-identical body is
//!    answered as applied. **Neither path checks a key form**: the identical
//!    retry was checked when it was first accepted, and a stale batch is never
//!    stored;
//! 2. only then the key forms, for a batch that is going to be stored;
//! 3. the pool cap, the duplicate ids and the store.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::error::DirectoryError;
use pigeon_crypto::prekey_batch::{SignedPrekeyBatch, VerifiedPrekeyBatch};
use rusqlite::Connection;

use super::PrekeyPublishOutcome;
use super::pool::{self, PoolState};
use super::rate::TargetDevice;
use crate::records::RecordStoreError;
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
    let existing = pool::read_state(connection, target)?;
    // A pool of another key is a purge that lost a race: it is no floor.
    let floor = existing.filter(|state| state.writer_key == writer_key);
    let settled = match &floor {
        Some(floor) => settle_against_floor(connection, target, floor, &signed)?,
        None => None,
    };
    if let Some(settled) = settled {
        return Ok(settled);
    }
    let verified = match check_key_forms(signed) {
        Ok(verified) => verified,
        Err(error) => return Ok(PrekeyPublishOutcome::Refused(Refusal::of(error))),
    };
    if existing.is_some() && floor.is_none() {
        pool::delete_keys(connection, target)?;
    }
    pool::write_state(
        connection,
        target,
        &PoolState {
            writer_key,
            sequence: verified.sequence(),
            body_digest: *verified.body_digest(),
        },
    )?;
    add_keys(connection, target, &verified, pool_size)
}

/// The answer for a batch at or below the floor, or `None` for a batch above it.
fn settle_against_floor(
    connection: &Connection,
    target: &TargetDevice,
    floor: &PoolState,
    signed: &SignedPrekeyBatch,
) -> Result<Option<PrekeyPublishOutcome>, RecordStoreError> {
    if signed.sequence() > floor.sequence {
        return Ok(None);
    }
    if signed.sequence() == floor.sequence && *signed.body_digest() == floor.body_digest {
        return Ok(Some(PrekeyPublishOutcome::Identical {
            stored: pool::len(connection, target)?,
        }));
    }
    Ok(Some(PrekeyPublishOutcome::Stale {
        current: floor.sequence,
    }))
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
