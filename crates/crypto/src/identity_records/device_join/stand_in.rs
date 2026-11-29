// SPDX-License-Identifier: AGPL-3.0-only
//! The stand-in for a missing device list (ADR 0021 sections 2.4
//! and 2.7, equal work).
//!
//! A node that answers "am I the custodian of this device?" reads the account's
//! stored join, decodes it ([`DeviceListJoin::from_bytes`]: every key is
//! checked for canonical form) and looks up the active holder of the device id
//! ([`DeviceListJoin::active_device`]). For an account the node does not know
//! that work would be skipped, and the response time of a read would then tell
//! a custodian from a stranger. [`StandInDeviceJoin`] does the same work on a
//! join that belongs to nobody, so a miss costs what a hit costs.
//!
//! **Why this is not a weakness of the verified types.** The stand-in is not a
//! [`DeviceListJoin`] or a `VerifiedDeviceList` and cannot become one: it
//! holds the stored bytes of a join and an account id, and its only operation,
//! [`StandInDeviceJoin::decode_and_look_up`], returns nothing but success or
//! the decoding error. No key, no `RemoteDevice` and no join leave it. It
//! belongs to a fresh account whose two identity keys nobody holds (an
//! `AccountId` is a hash of both, so no real account can have it) and its device keys are fresh
//! public keys whose private halves were dropped (and zeroized) at once
//! inside `crate::device_auth` ([`DeviceAuthPublicKey::stand_in`]). The
//! stored bytes decode only for the stand-in's own account id: decoding them
//! for a real account fails like a damaged row. The stand-in holds no secret.
//!
//! **Custom construction** (flagged for security review): a made-up join that
//! runs through the real decoder, kept outside the types that carry authority.

use std::hint::black_box;

use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

use super::DeviceListJoin;
use crate::account::{AccountId, IdentityPqKeyHash};
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::{CryptoError, RecordError};
use crate::identity::IdentityPublicKey;
use crate::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN};
use crate::identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};

/// Number of device ids a device list can hold at once (`DeviceId` accepts
/// `1..=127`).
const DEVICE_IDS: usize = 127;
/// The version of the stand-in's join: any value decodes, so it is the first.
const STAND_IN_VERSION: u64 = 1;

/// A join of made-up devices that a node decodes when it has no join for an
/// account, so a miss does the work of a hit. Public data; see the module
/// documentation for why no authority comes out of it.
#[derive(Clone, Debug)]
pub struct StandInDeviceJoin {
    /// The stored form of the join (`DeviceListJoin::to_bytes`).
    bytes: Vec<u8>,
    /// The fresh account the join belongs to.
    account_id: AccountId,
}

impl StandInDeviceJoin {
    /// The device count of [`StandInDeviceJoin::typical`]: a desktop, a phone
    /// and a tablet, plus one revoked entry, because a join keeps the keys of
    /// revoked devices as tombstones (ADR 0014 section 2.4). The decode cost
    /// grows with the entries (one key check each), so a node that knows its
    /// own typical account passes that count to [`StandInDeviceJoin::new`]
    /// instead. This is a documented guess, not a spec value.
    pub const TYPICAL_DEVICE_COUNT: usize = 4;

    /// A stand-in with [`StandInDeviceJoin::TYPICAL_DEVICE_COUNT`] entries.
    ///
    /// # Errors
    ///
    /// [`RecordError::Internal`] if a fresh key cannot be made (never for an
    /// honest random scalar).
    pub fn typical() -> Result<Self, RecordError> {
        Self::new(Self::TYPICAL_DEVICE_COUNT)
    }

    /// A stand-in whose join has `device_count` entries (ascending ids, the
    /// oldest holders revoked once the ids are used up), built from fresh keys
    /// whose private halves are dropped before this returns.
    ///
    /// # Errors
    ///
    /// [`RecordError::DeviceListFull`] if `device_count` is more than a join
    /// can hold ([`MAX_DEVICE_ENTRIES`]); [`RecordError::Internal`] if a fresh
    /// key cannot be made.
    pub fn new(device_count: usize) -> Result<Self, RecordError> {
        if device_count > MAX_DEVICE_ENTRIES {
            return Err(RecordError::DeviceListFull);
        }
        let account_id = fresh_account_id().map_err(|_| RecordError::Internal)?;
        // Every key first listed by the stand-in's one version, as a signed
        // list gives it.
        let devices = fresh_devices(device_count)?.signed_at(STAND_IN_VERSION);
        let served = devices.served_view(&devices);
        let join = DeviceListJoin {
            join: VerifiedDeviceList::stored(account_id, STAND_IN_VERSION, devices),
            served,
        };
        Ok(Self {
            bytes: join.to_bytes(),
            account_id,
        })
    }

    /// Does the work of reading a stored join for a custodian lookup: decodes
    /// it with every check of [`DeviceListJoin::from_bytes`] and looks up the
    /// active holder of `device_id`, then drops both. Nothing is returned, and
    /// the compiler is told the results are used so the work stays.
    ///
    /// # Errors
    ///
    /// [`RecordError::InvalidJoinState`] if the stand-in does not decode,
    /// which a stand-in made by this module never does. The caller treats it
    /// as an internal fault, never as an answer to the request.
    pub fn decode_and_look_up(&self, device_id: DeviceId) -> Result<(), RecordError> {
        black_box(self.look_up(device_id)?);
        Ok(())
    }

    /// The decode and the lookup of a real read, keeping the holder for the
    /// tests. Private: nothing outside this module sees a `RemoteDevice` of the
    /// stand-in.
    fn look_up(&self, device_id: DeviceId) -> Result<Option<RemoteDevice>, RecordError> {
        let join = DeviceListJoin::from_bytes(black_box(&self.bytes), &self.account_id)?;
        Ok(black_box(join.active_device(device_id)))
    }
}

/// The account of a made-up pair of identity keys nobody holds: the classical
/// key is a [`DeviceAuthPublicKey::stand_in`], whose scalar was dropped at once,
/// and the PQ key is 2 592 drawn bytes (every such string is an ML-DSA-87 public
/// key, spec section 3.13.7), whose signing seed never existed.
fn fresh_account_id() -> Result<AccountId, CryptoError> {
    let public = DeviceAuthPublicKey::stand_in()?;
    let identity = IdentityPublicKey::from_serialized(&public.serialize())
        .map_err(|_| CryptoError::Internal)?;
    let mut pq_bytes = vec![0_u8; PQ_PUBLIC_KEY_LEN];
    crate::random::fill(&mut pq_bytes);
    let identity_pq =
        IdentityPqPublicKey::from_bytes(&pq_bytes).map_err(|_| CryptoError::Internal)?;
    Ok(AccountId::of(
        &identity,
        &IdentityPqKeyHash::of(&identity_pq),
    ))
}

/// `device_count` fresh public keys under ids `1..=127` in turn; a holder is
/// revoked when its id is given again, like a long-lived account's join.
fn fresh_devices(device_count: usize) -> Result<DeviceSet, RecordError> {
    let mut devices = DeviceSet::new();
    for index in 0..device_count {
        let id = u8::try_from(index % DEVICE_IDS + 1).map_err(|_| RecordError::Internal)?;
        let device_id = DeviceId::new(id).map_err(|_| RecordError::Internal)?;
        let key = DeviceAuthPublicKey::stand_in().map_err(|_| RecordError::Internal)?;
        if let Some(previous) = devices.active_key(device_id) {
            devices.revoke(&previous)?;
        }
        devices.add(device_id, key)?;
    }
    Ok(devices)
}

#[cfg(test)]
mod tests;
