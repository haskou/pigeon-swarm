// SPDX-License-Identifier: AGPL-3.0-only
//! The layout step of the two stored records of the own-device notice: every rule of the observed
//! set and of the anchor but the canonical form of the device keys, and the one body of the rules
//! that hold between the two (ADR 0027 sections 2.4 and 10.2).
//!
//! A canonical key check is a curve operation and the two records hold up to 2 048 keys, so a read
//! that only denies (the send permit, the sweep of the own rows) makes none: it takes a
//! [`RawObservation`]. The bytes never leave this module: a raw observation says whether a key the
//! caller holds is revoked, and gives the revoked keys whose hash a stored name holds, each checked
//! before it is returned. The full reads of the set and of the anchor go through the same step.
//!
//! A key that is not canonical equals no key a caller can ask for, and no name is made from it, so
//! what this step leaves unchecked never turns a denial into a permission.

use std::collections::{BTreeMap, BTreeSet};

use pigeon_proto::identity_records::{
    DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceEntry, DeviceState, MAX_DEVICE_ENTRIES, MAX_DEVICE_ID,
};
use pigeon_proto::mailbox_v1::limits::CURVE25519_KEY_TYPE;

use super::super::checkpoint::{Checkpoint, HeldEntry};
use super::super::entry::KeyBytes;
use super::error::ObservationError;
use super::observed_set::Marks;
use crate::account::{ACCOUNT_ID_LEN, AccountId};
use crate::address::is_hash_of_unchecked_key_in;
use crate::device::DeviceId;
use crate::device_auth::{DEVICE_ADDRESS_HASH_LEN, DeviceAuthPublicKey};

/// Format byte of the stored set.
pub(super) const SET_FORMAT: u8 = 0x02;
/// State byte of a listed key (the `DeviceList` layout's value, ADR 0011 section 2.2).
pub(super) const STATE_LISTED: u8 = 0x01;
/// State byte of a revoked key.
pub(super) const STATE_REVOKED: u8 = 0x02;
/// Mark byte of a key that has not raised `ThisDeviceDisplaced`.
pub(super) const MARK_UNSET: u8 = 0x00;
/// Mark byte of a key that has raised `ThisDeviceDisplaced`.
pub(super) const MARK_SET: u8 = 0x01;
/// Bytes before the entries: format, account, floor, compacted count, count.
pub(super) const SET_HEADER_BYTES: usize = 1 + ACCOUNT_ID_LEN + 8 + 4 + 2;
/// Bytes of one entry: key, device id, state, mark, `added_at`.
pub(super) const ENTRY_BYTES: usize = DEVICE_AUTH_PUBLIC_KEY_BYTES + 1 + 1 + 1 + 8;
/// Format byte of the stored anchor.
pub(super) const ANCHOR_FORMAT: u8 = 0x01;
/// Bytes before the tombstones: format, own key, listing id, count.
pub(super) const ANCHOR_HEADER_BYTES: usize = 1 + DEVICE_AUTH_PUBLIC_KEY_BYTES + 1 + 2;

const _: () = assert!(MAX_DEVICE_ENTRIES <= u16::MAX as usize);

/// The observed set as the rules of its layout leave it: each entry with its key as bytes.
pub(super) struct RawSet {
    pub(super) entries: BTreeMap<KeyBytes, DeviceEntry>,
    pub(super) marks: Marks,
    pub(super) checkpoint: Checkpoint,
}

impl HeldEntry for DeviceEntry {
    fn is_revoked(&self) -> bool {
        self.state == DeviceState::Revoked
    }

    fn added_at(&self) -> u64 {
        self.added_at
    }
}

impl RawSet {
    /// The rules of `ObservedSet::from_bytes` but the canonical form of the keys; a key has the
    /// type byte `0x05`.
    ///
    /// # Errors
    ///
    /// [`ObservationError::InvalidObservedSet`].
    pub(super) fn parse(
        bytes: &[u8],
        account_id: &AccountId,
        observation_full_version: Option<u64>,
    ) -> Result<Self, ObservationError> {
        let invalid = |_| ObservationError::InvalidObservedSet;
        let (header, body) = bytes
            .split_at_checked(SET_HEADER_BYTES)
            .ok_or(ObservationError::InvalidObservedSet)?;
        let (format, header) = header.split_at(1);
        let (stored_account, header) = header.split_at(ACCOUNT_ID_LEN);
        let (floor, header) = header.split_at(8);
        let (compacted_count, count) = header.split_at(4);
        let checkpoint = Checkpoint::stored(
            u64::from_be_bytes(floor.try_into().map_err(invalid)?),
            u32::from_be_bytes(compacted_count.try_into().map_err(invalid)?),
        )
        .ok_or(ObservationError::InvalidObservedSet)?;
        let count = usize::from(u16::from_be_bytes(count.try_into().map_err(invalid)?));
        if format != [SET_FORMAT]
            || stored_account != account_id.as_bytes()
            || !(1..=MAX_DEVICE_ENTRIES).contains(&count)
            || (observation_full_version.is_some() && count != MAX_DEVICE_ENTRIES)
        {
            return Err(ObservationError::InvalidObservedSet);
        }
        let (body, own_ids) = body
            .split_at_checked(count * ENTRY_BYTES)
            .ok_or(ObservationError::InvalidObservedSet)?;
        let mut set = Self {
            entries: BTreeMap::new(),
            marks: Marks {
                keys: BTreeSet::new(),
                own_key_ids: own_key_ids_from(own_ids)?,
            },
            checkpoint,
        };
        for chunk in body.as_chunks::<ENTRY_BYTES>().0 {
            let (entry, marked) = entry_from_chunk(chunk)?;
            let key = entry.auth_public_key;
            if set
                .entries
                .last_key_value()
                .is_some_and(|(previous, _)| *previous >= key)
            {
                return Err(ObservationError::InvalidObservedSet);
            }
            if marked {
                set.marks.keys.insert(key);
            }
            set.entries.insert(key, entry);
        }
        Ok(set)
    }
}

/// The anchor as the rules of its layout leave it: T strictly ascending.
pub(super) struct RawAnchor {
    pub(super) own_key: KeyBytes,
    pub(super) listing_id: DeviceId,
    pub(super) tombstones: Vec<KeyBytes>,
}

impl RawAnchor {
    /// The rules of `OwnDeviceAnchor::from_bytes` that need no observed set. Its keys are bytes:
    /// the set it is matched with ([`SetView::matches_anchor`]) must hold each of them.
    ///
    /// # Errors
    ///
    /// [`ObservationError::InvalidAnchor`].
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, ObservationError> {
        let (header, body) = bytes
            .split_first_chunk::<ANCHOR_HEADER_BYTES>()
            .ok_or(ObservationError::InvalidAnchor)?;
        let (format, header) = header.split_at(1);
        let (own_key, header) = header.split_at(DEVICE_AUTH_PUBLIC_KEY_BYTES);
        let (listing_id, count) = header.split_at(1);
        let count = usize::from(u16::from_be_bytes(
            count
                .try_into()
                .map_err(|_| ObservationError::InvalidAnchor)?,
        ));
        // No cap of its own: the set must hold each key, and it holds at most `MAX_DEVICE_ENTRIES`.
        if format != [ANCHOR_FORMAT] || body.len() != count * DEVICE_AUTH_PUBLIC_KEY_BYTES {
            return Err(ObservationError::InvalidAnchor);
        }
        let tombstones = body.as_chunks::<DEVICE_AUTH_PUBLIC_KEY_BYTES>().0.to_vec();
        if tombstones.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(ObservationError::InvalidAnchor);
        }
        Ok(Self {
            own_key: own_key
                .try_into()
                .map_err(|_| ObservationError::InvalidAnchor)?,
            listing_id: DeviceId::new(listing_id.first().copied().unwrap_or(0))
                .map_err(|_| ObservationError::InvalidAnchor)?,
            tombstones,
        })
    }
}

/// An observed set as the rules between it and its anchor read it, its keys checked or not.
pub(super) struct SetView<'a, E> {
    pub(super) entries: &'a BTreeMap<KeyBytes, E>,
    pub(super) marks: &'a Marks,
    pub(super) checkpoint: Checkpoint,
}

impl<E: HeldEntry> SetView<'_, E> {
    /// Whether the anchor of `own_key`, `listing_id` and `tombstones` matches this set: the
    /// invariants of `OwnDeviceAnchor`, the one body of them.
    pub(super) fn matches_anchor<'k>(
        &self,
        own_key: &KeyBytes,
        listing_id: DeviceId,
        mut tombstones: impl Iterator<Item = &'k KeyBytes>,
    ) -> bool {
        let tombstones_held_revoked = tombstones
            .all(|key| key > own_key && self.entries.get(key).is_some_and(HeldEntry::is_revoked));
        let canonical_under_the_floor = self.entries.iter().all(|(key, entry)| {
            key == own_key || !entry.is_revoked() || !self.checkpoint.covers(entry.added_at())
        });
        self.entries.contains_key(own_key)
            && canonical_under_the_floor
            && tombstones_held_revoked
            && self.marks.keys.iter().all(|key| key > own_key)
            && !self.marks.own_key_ids.contains(&listing_id)
    }
}

/// The observed set, read with the anchor stored beside it, whose layout holds every rule but one:
/// no key was checked for canonical form. It has no reader of a key and no `Debug`.
pub struct RawObservation {
    set: RawSet,
}

impl RawObservation {
    /// The observation the two records of `account_id` hold: every rule of
    /// `ObservedSet::from_bytes` and of `OwnDeviceAnchor::from_bytes` but the canonical form of the
    /// keys.
    ///
    /// # Errors
    ///
    /// [`ObservationError::InvalidObservedSet`] for the set and
    /// [`ObservationError::InvalidAnchor`] for the anchor, as those two.
    pub fn from_rows(
        set: &[u8],
        anchor: &[u8],
        account_id: &AccountId,
        observation_full_version: Option<u64>,
    ) -> Result<Self, ObservationError> {
        let set = RawSet::parse(set, account_id, observation_full_version)?;
        let anchor = RawAnchor::parse(anchor)?;
        let view = SetView {
            entries: &set.entries,
            marks: &set.marks,
            checkpoint: set.checkpoint,
        };
        if view.matches_anchor(&anchor.own_key, anchor.listing_id, anchor.tombstones.iter()) {
            Ok(Self { set })
        } else {
            Err(ObservationError::InvalidAnchor)
        }
    }

    /// As `ObservedSet::is_revoked`.
    #[must_use]
    pub fn is_revoked(&self, key: &DeviceAuthPublicKey) -> bool {
        self.set
            .entries
            .get(&key.serialize())
            .is_some_and(HeldEntry::is_revoked)
    }

    /// As `ObservedSet::revokes`.
    #[must_use]
    pub fn revokes(&self, key: &DeviceAuthPublicKey, added_at: u64) -> bool {
        self.set
            .checkpoint
            .revokes(&self.set.entries, key, added_at)
    }

    /// The keys the set holds as revoked whose device address hash is in `held`, the hashes that
    /// the stored names of the own account hold: only these are checked for canonical form. A
    /// name is written from a canonical key, so a key that is not canonical is no hit.
    #[must_use]
    pub fn revoked_in(
        &self,
        held: &BTreeSet<[u8; DEVICE_ADDRESS_HASH_LEN]>,
    ) -> Vec<DeviceAuthPublicKey> {
        self.set
            .entries
            .iter()
            .filter(|(key, entry)| entry.is_revoked() && is_hash_of_unchecked_key_in(key, held))
            .filter_map(|(key, _)| DeviceAuthPublicKey::from_serialized(key).ok())
            .collect()
    }
}

/// The own key's id set: a count, then that many ids in `1..=127`, strictly
/// ascending, and nothing after them.
fn own_key_ids_from(bytes: &[u8]) -> Result<BTreeSet<DeviceId>, ObservationError> {
    let (count, ids) = bytes
        .split_first()
        .ok_or(ObservationError::InvalidObservedSet)?;
    if *count > MAX_DEVICE_ID || ids.len() != usize::from(*count) {
        return Err(ObservationError::InvalidObservedSet);
    }
    let mut own_key_ids = BTreeSet::new();
    for id in ids {
        let device_id = DeviceId::new(*id).map_err(|_| ObservationError::InvalidObservedSet)?;
        if own_key_ids
            .last()
            .is_some_and(|previous| *previous >= device_id)
        {
            return Err(ObservationError::InvalidObservedSet);
        }
        own_key_ids.insert(device_id);
    }
    Ok(own_key_ids)
}

/// One stored entry and whether its mark is set: its key with the type byte `0x05` and not checked
/// for canonical form (ADR 0001 section 2.9), its id, state and mark in range and an `added_at` of
/// 1 or more.
fn entry_from_chunk(chunk: &[u8; ENTRY_BYTES]) -> Result<(DeviceEntry, bool), ObservationError> {
    let invalid = |_| ObservationError::InvalidObservedSet;
    let (key, rest) = chunk.split_at(DEVICE_AUTH_PUBLIC_KEY_BYTES);
    let (rest, added_at) = rest.split_at(3);
    let auth_public_key: KeyBytes = key.try_into().map_err(invalid)?;
    let added_at = u64::from_be_bytes(added_at.try_into().map_err(invalid)?);
    let (device_id, state, marked) = match *rest {
        [device_id, STATE_LISTED, MARK_UNSET] => (device_id, DeviceState::Listed, false),
        [device_id, STATE_LISTED, MARK_SET] => (device_id, DeviceState::Listed, true),
        [device_id, STATE_REVOKED, MARK_UNSET] => (device_id, DeviceState::Revoked, false),
        [device_id, STATE_REVOKED, MARK_SET] => (device_id, DeviceState::Revoked, true),
        _ => return Err(ObservationError::InvalidObservedSet),
    };
    if auth_public_key[0] != CURVE25519_KEY_TYPE
        || added_at == 0
        || DeviceId::new(device_id).is_err()
    {
        return Err(ObservationError::InvalidObservedSet);
    }
    let entry = DeviceEntry {
        auth_public_key,
        device_id,
        state,
        added_at,
    };
    Ok((entry, marked))
}
