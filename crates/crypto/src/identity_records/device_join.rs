// SPDX-License-Identifier: AGPL-3.0-only
//! The node's view of an account's devices (ADR 0014 section 2.4, card
//! PS-310): the join of every `DeviceList` the node accepted, never the latest
//! list alone, kept as persistent state next to the stored record.
//!
//! An owner device may publish a higher version that did not see a
//! revocation yet (ADR 0011 section 2.6 point 4). A node that took the latest
//! list would then let a revoked key write bundles and prekeys again. So
//! [`DeviceListJoin::accept`] verifies a received list exactly as a contact
//! does ([`VerifiedDeviceList::verify`] with the known list), and in addition
//! **refuses** a list that lists as not revoked a key the join holds as
//! revoked ([`RecordError::RevivesRevokedKey`], `CONFLICT`): the publisher
//! fetches, merges and publishes the next version. A revoked key is therefore
//! never an active writer on the node, in any order of arrival of the lists
//! the node accepts. The node serves the signed bytes of the highest accepted
//! version unchanged; this join is its own state.
//!
//! **Persistent state** ([`DeviceListJoin::to_bytes`],
//! [`DeviceListJoin::from_bytes`]), a fixed layout with one encoding, big-endian
//! integers, the entries in strictly ascending key order:
//!
//! ```text
//! u8 format = 0x01 || account_id (32) || u64 version || u16 count
//! || count x (device_auth_public_key (33) || u8 device_id || u8 state)
//! state: 0x01 listed, 0x02 revoked (the `DeviceList` layout's values)
//! ```
//!
//! It is public data (spec §4.8), stored by the node with the account's
//! floors (ADR 0014 section 2.10). It is read back with every check a
//! received list gets (exact length, count cap, key order, canonical keys,
//! device ids, closed states), so a damaged row is refused, never trusted.

use pigeon_proto::identity_records::{
    ACCOUNT_ID_BYTES, DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceEntry, DeviceList, DeviceState,
    MAX_DEVICE_ENTRIES,
};

use super::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};
use super::{AccountKeys, RecordCodec};
use crate::account::AccountId;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;

/// Format byte of the stored state.
const STATE_FORMAT: u8 = 0x01;
/// State byte of a listed key (the `DeviceList` layout's value, ADR 0011 section 2.2).
const STATE_LISTED: u8 = 0x01;
/// State byte of a revoked key.
const STATE_REVOKED: u8 = 0x02;
/// Bytes before the entries: format, account, version, count.
const HEADER_BYTES: usize = 1 + ACCOUNT_ID_BYTES + 8 + 2;
/// Bytes of one entry: key, device id, state.
const ENTRY_BYTES: usize = DEVICE_AUTH_PUBLIC_KEY_BYTES + 1 + 1;

const _: () = assert!(MAX_DEVICE_ENTRIES <= u16::MAX as usize);

/// The join of every `DeviceList` a node accepted for one account. Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceListJoin(VerifiedDeviceList);

impl DeviceListJoin {
    /// Verifies a received `DeviceList` against the account's keys (from the
    /// node's stored, verified `IdentityDoc`) and joins it to `current`, the
    /// node's join for the account (`None` before its first list).
    ///
    /// The checks of [`VerifiedDeviceList::verify`] (canonical form, keys,
    /// account, a version above `current`'s, both signatures, `XEdDSA` first),
    /// then the revival rule, then the join. The idempotent case (a list
    /// byte-identical to the stored one) is the node's, before this call (ADR
    /// 0014 section 2.9).
    ///
    /// # Errors
    ///
    /// [`RecordError::RevivesRevokedKey`] if the list lists as not revoked a
    /// key `current` holds as revoked; [`RecordError::WrongAccount`] if
    /// `current` is another account's; otherwise the first check that fails,
    /// as for [`VerifiedDeviceList::verify`].
    pub fn accept(
        bytes: &[u8],
        keys: &AccountKeys,
        current: Option<&Self>,
    ) -> Result<Self, RecordError> {
        let known = current.map(|join| &join.0);
        let joined = VerifiedDeviceList::verify(bytes, keys, known)?;
        // Only a list the identity signed reaches this check (ADR 0014 section
        // 2.4: `CONFLICT`). The join itself lost which keys the list revived,
        // so the verified bytes are read once more.
        if let Some(known) = known
            && revives_a_revoked_key(bytes, known.devices())?
        {
            return Err(RecordError::RevivesRevokedKey);
        }
        Ok(Self(joined))
    }

    /// The account.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        self.0.account_id()
    }

    /// The highest accepted version: the node's floor for the `DeviceList`.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.0.version()
    }

    /// The joined devices.
    #[must_use]
    pub const fn devices(&self) -> &DeviceSet {
        self.0.devices()
    }

    /// The active holder of `device_id`: the only key that may write that
    /// id's bundle and one-time prekeys (ADR 0014 section 2.4;
    /// `DEVICE_NOT_ACTIVE` when `None`).
    #[must_use]
    pub fn active_device(&self, device_id: DeviceId) -> Option<RemoteDevice> {
        self.0.active_device(device_id)
    }

    /// The keys that were the active holder of their id in `previous` and are
    /// not in this join: the bundles and one-time prekey pools the node
    /// purges at once (ADR 0014 section 2.6), in ascending id order.
    #[must_use]
    pub fn no_longer_active(&self, previous: &Self) -> Vec<(DeviceId, DeviceAuthPublicKey)> {
        previous
            .devices()
            .active()
            .into_iter()
            .filter(|(device_id, key)| self.devices().active_key(*device_id) != Some(*key))
            .collect()
    }

    /// The persistent state, in the layout of the module documentation.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let entries = self.devices().entries();
        let mut bytes = Vec::with_capacity(HEADER_BYTES + entries.len() * ENTRY_BYTES);
        bytes.push(STATE_FORMAT);
        bytes.extend_from_slice(self.account_id().as_bytes());
        bytes.extend_from_slice(&self.version().to_be_bytes());
        let count = u16::try_from(entries.len()).unwrap_or(u16::MAX);
        bytes.extend_from_slice(&count.to_be_bytes());
        for entry in &entries {
            bytes.extend_from_slice(&entry.auth_public_key);
            bytes.push(entry.device_id);
            bytes.push(match entry.state {
                DeviceState::Listed => STATE_LISTED,
                DeviceState::Revoked => STATE_REVOKED,
            });
        }
        bytes
    }

    /// Reads stored state back for the account `account_id`, with every
    /// check of the module documentation.
    ///
    /// # Errors
    ///
    /// [`RecordError::InvalidJoinState`] for any length, format, count, order,
    /// key, device id, state or account problem; nothing is partially read.
    pub fn from_bytes(bytes: &[u8], account_id: &AccountId) -> Result<Self, RecordError> {
        let (header, body) = bytes
            .split_at_checked(HEADER_BYTES)
            .ok_or(RecordError::InvalidJoinState)?;
        let (format, header) = header.split_at(1);
        let (stored_account, header) = header.split_at(ACCOUNT_ID_BYTES);
        let (version, count) = header.split_at(8);
        let count = usize::from(u16::from_be_bytes(
            count
                .try_into()
                .map_err(|_| RecordError::InvalidJoinState)?,
        ));
        if format != [STATE_FORMAT]
            || stored_account != account_id.as_bytes()
            || count > MAX_DEVICE_ENTRIES
            || body.len() != count * ENTRY_BYTES
        {
            return Err(RecordError::InvalidJoinState);
        }
        let entries = body
            .as_chunks::<ENTRY_BYTES>()
            .0
            .iter()
            .map(entry_from_state)
            .collect::<Result<Vec<_>, _>>()?;
        let ascending = entries
            .windows(2)
            .all(|pair| pair[0].auth_public_key < pair[1].auth_public_key);
        if !ascending {
            return Err(RecordError::InvalidJoinState);
        }
        let devices =
            DeviceSet::from_entries(&entries).map_err(|_| RecordError::InvalidJoinState)?;
        let version = u64::from_be_bytes(
            version
                .try_into()
                .map_err(|_| RecordError::InvalidJoinState)?,
        );
        Ok(Self(VerifiedDeviceList::stored(
            *account_id,
            version,
            devices,
        )))
    }
}

/// Whether the `DeviceList` in `bytes` lists as not revoked a key that
/// `known` holds as revoked.
fn revives_a_revoked_key(bytes: &[u8], known: &DeviceSet) -> Result<bool, RecordError> {
    let received = <DeviceList as RecordCodec>::decode(bytes)?;
    let revoked: Vec<_> = known
        .revoked()
        .iter()
        .map(DeviceAuthPublicKey::serialize)
        .collect();
    Ok(received.fields.devices.iter().any(|entry| {
        entry.state == DeviceState::Listed && revoked.contains(&entry.auth_public_key)
    }))
}

/// One stored entry; the key and the id are checked by `DeviceSet::from_entries`.
fn entry_from_state(chunk: &[u8; ENTRY_BYTES]) -> Result<DeviceEntry, RecordError> {
    let (key, rest) = chunk.split_at(DEVICE_AUTH_PUBLIC_KEY_BYTES);
    let (device_id, state) = match *rest {
        [device_id, STATE_LISTED] => (device_id, DeviceState::Listed),
        [device_id, STATE_REVOKED] => (device_id, DeviceState::Revoked),
        _ => return Err(RecordError::InvalidJoinState),
    };
    Ok(DeviceEntry {
        auth_public_key: key.try_into().map_err(|_| RecordError::InvalidJoinState)?,
        device_id,
        state,
    })
}

#[cfg(test)]
mod tests;
