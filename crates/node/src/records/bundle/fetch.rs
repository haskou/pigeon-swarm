// SPDX-License-Identifier: AGPL-3.0-only
//! `FetchBundle` (ADR 0014 sections 2.6 rule 2 and 2.7): the bundle of the active
//! holder of a device id and, when the limits allow, the oldest one-time prekey,
//! deleted in the transaction that decides to hand it out.
//!
//! **A one-time prekey is handed out only when all of these hold**; otherwise the
//! bundle is served without one, with the same shape as for an empty pool: the
//! requester is known (a source prefix); the pool exists, was written by the active
//! holder and is not empty (an empty pool costs no token); the requester's bucket and
//! the target's hour both allow it ([`PrekeyRateLimiter::allows`], nothing charged yet).
//!
//! The delete commits first and the limits are charged after it, so a store that fails
//! hands nothing out and charges nothing.

use std::time::Instant;

use pigeon_crypto::device::DeviceId;
use pigeon_proto::directory::OneTimePrekey;
use pigeon_proto::directory::limits::CURVE_PUBLIC_KEY_BYTES;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::TransactionBehavior;

use super::store::SqliteBundleStore;
use super::{BundleFetchOutcome, schema};
use crate::connection_gate::SourceKeys;
use crate::records::RecordStoreError;
use crate::records::prekeys::{TargetDevice, pool};
use crate::store::lock;

/// The bundle of `device_id` of `account_id` and, if allowed, a one-time prekey.
pub(super) fn fetch(
    store: &SqliteBundleStore,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device_id: DeviceId,
    requester: Option<SourceKeys>,
    now: Instant,
) -> Result<BundleFetchOutcome, RecordStoreError> {
    // Before the lock: see `AccountKeyLookup`. A device without an active
    // holder has no bundle to serve, whatever rows a lost race left.
    let Some(device) = store.device_lists.active_device(account_id, device_id)? else {
        return Ok(BundleFetchOutcome::NotFound);
    };
    let writer_key = device.key().serialize();
    // The read connection: serving the bundle never waits for a writer.
    let Some(bundle) = schema::read_written_by(
        &store.database.reader(),
        account_id,
        device_id.get(),
        &writer_key,
    )?
    else {
        return Ok(BundleFetchOutcome::NotFound);
    };
    let target = TargetDevice {
        account_id: *account_id,
        device_id,
    };
    let one_time_prekey = match requester {
        Some(requester) => take_one_time_prekey(store, requester, &target, &writer_key, now)?,
        None => None,
    };
    Ok(BundleFetchOutcome::Served {
        bundle: bundle.record,
        one_time_prekey,
    })
}

/// Takes the oldest key of the pool of `target` for `requester`, or none.
fn take_one_time_prekey(
    store: &SqliteBundleStore,
    requester: SourceKeys,
    target: &TargetDevice,
    writer_key: &[u8; CURVE_PUBLIC_KEY_BYTES],
    now: Instant,
) -> Result<Option<OneTimePrekey>, RecordStoreError> {
    // Cheap refusals first, without the write lock: a pool that is not the
    // active holder's, and a requester over a limit.
    match pool::read_state(&store.database.reader(), target)? {
        Some(state) if state.writer_key == *writer_key => {}
        _ => return Ok(None),
    }
    if !lock(&store.rate).allows(requester, target, now) {
        return Ok(None);
    }
    let mut connection = store.database.writer();
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Checked again under the write lock: fetches run concurrently, and the check and the charge
    // below must be one step among them, or a burst of fetches that all passed the check above
    // would each take a key.
    if !lock(&store.rate).allows(requester, target, now) {
        return Ok(None);
    }
    // The pool is read again under the write lock: it may have been purged or
    // emptied since.
    match pool::read_state(&transaction, target)? {
        Some(state) if state.writer_key == *writer_key => {}
        _ => return Ok(None),
    }
    let Some(prekey) = pool::take_oldest(&transaction, target)? else {
        return Ok(None);
    };
    transaction.commit()?;
    lock(&store.rate).charge(requester, target, now);
    Ok(Some(prekey))
}
