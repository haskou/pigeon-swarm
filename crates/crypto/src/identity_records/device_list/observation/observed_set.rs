// SPDX-License-Identifier: AGPL-3.0-only
//! The observed set of ADR 0027 section 2.1 and its canonical encoding.
//!
//! For every device key that any verified own `DeviceList` has shown this
//! device: the key, the smallest device id any such list gave it, one state,
//! listed or revoked, the smallest `added_at` any such list gave it, and a
//! displacement mark, set once the key raised `ThisDeviceDisplaced` (rules (a)
//! and (c) of ADR 0027 section 2.4). For the own key the mark is a set of
//! device ids, one per id under which rule (b) raised, kept apart from the
//! entries. The set also keeps the highest floor and the highest
//! `compacted_count` it observed (ADR 0027 section 2.10 point 2). A state only
//! moves from absent to listed, from absent to revoked or from listed to
//! revoked; an id only moves down; a mark only moves from unset to set and the
//! id set only grows; the floor and the count only go up. The set shrinks
//! only by its floor: the step that raises the floor drops every key but the
//! own key that the set holds as revoked with an `added_at` below it (row D22
//! of spec section 3.2.1; the own key stays, the anchor names it), so the set
//! holds at most [`MAX_DEVICE_ENTRIES`] keys per floor (the cap of the
//! `DeviceList`, ADR 0011 section 2.6). It is used for
//! notices only: it never feeds a signature, an authorisation, a session or a
//! list this device publishes, and no rule reads its ids (section 2.1, "The
//! stored ids decide nothing").
//!
//! The stored form, all integers big endian:
//!
//! ```text
//! format (1)        = 0x02
//! account_id (32)
//! floor (8)         0 exactly when compacted_count is 0
//! compacted_count (4)
//! count (2)         1..=1024
//! count × (device key (33), device id (1), state (1): 0x01 listed, 0x02 revoked,
//!          mark (1): 0x00 unset, 0x01 set, added_at (8): 1 or more)
//!                   in strictly ascending key order
//! own_id_count (1)  0..=127
//! own_id_count × device id (1), 1..=127, strictly ascending: the own key's mark
//! ```
//!
//! [`ObservedSet::from_bytes`] refuses anything [`ObservedSet::to_bytes`]
//! would not have written. The checks that need the own key (its own entry
//! carries no mark, every marked key is larger than it, the listing id is not
//! in the id set, no other revoked key below the floor) are made with the
//! anchor that names it
//! (`OwnDeviceAnchor::from_bytes`). The version stored in the single
//! `ObservationFull` notice (ADR 0027 section 2.6) is not part of these bytes:
//! the notice record is its one home, and the reader passes it in.

use std::collections::{BTreeMap, BTreeSet};

use pigeon_proto::identity_records::{
    DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceEntry, DeviceState, MAX_DEVICE_ENTRIES, MAX_DEVICE_ID,
};

use super::super::checkpoint::Checkpoint;
use super::super::entry::{Entry, KeyBytes};
use super::error::ObservationError;
use crate::account::{ACCOUNT_ID_LEN, AccountId};
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;

/// Format byte of the stored set.
const FORMAT: u8 = 0x02;
/// State byte of a listed key (the `DeviceList` layout's value, ADR 0011 section 2.2).
const STATE_LISTED: u8 = 0x01;
/// State byte of a revoked key.
const STATE_REVOKED: u8 = 0x02;
/// Mark byte of a key that has not raised `ThisDeviceDisplaced`.
const MARK_UNSET: u8 = 0x00;
/// Mark byte of a key that has raised `ThisDeviceDisplaced`.
const MARK_SET: u8 = 0x01;
/// Bytes before the entries: format, account, floor, compacted count, count.
const HEADER_BYTES: usize = 1 + ACCOUNT_ID_LEN + 8 + 4 + 2;
/// Bytes of one entry: key, device id, state, mark, `added_at`.
const ENTRY_BYTES: usize = DEVICE_AUTH_PUBLIC_KEY_BYTES + 1 + 1 + 1 + 8;

const _: () = assert!(MAX_DEVICE_ENTRIES <= u16::MAX as usize);

/// What the observed set holds for one key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ObservedKeyState {
    /// Some list showed the key listed, and none revoked.
    Listed,
    /// Some list showed the key revoked; it stays revoked.
    Revoked,
}

/// Every device key the account's verified `DeviceList`s have shown this
/// device (module documentation). Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ObservedSet {
    account_id: AccountId,
    entries: BTreeMap<KeyBytes, Entry>,
    marks: Marks,
    /// The highest floor and count observed.
    checkpoint: Checkpoint,
    /// The version the single `ObservationFull` notice stores, if it exists.
    observation_full_version: Option<u64>,
}

/// The displacement marks of ADR 0027 section 2.4: the keys that raised rule
/// (a) or (c), each once, and the device ids under which the own key raised
/// rule (b), each once. Every marked key is held by the set.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(super) struct Marks {
    /// Keys whose mark is set.
    pub(super) keys: BTreeSet<KeyBytes>,
    /// The own key's mark: ids other than the listing id that raised (b).
    pub(super) own_key_ids: BTreeSet<DeviceId>,
}

impl ObservedSet {
    /// The set of a profile that has observed no list yet (nothing stored).
    #[must_use]
    pub const fn empty(account_id: AccountId) -> Self {
        Self {
            account_id,
            entries: BTreeMap::new(),
            marks: Marks {
                keys: BTreeSet::new(),
                own_key_ids: BTreeSet::new(),
            },
            checkpoint: Checkpoint {
                floor: 0,
                compacted_count: 0,
            },
            observation_full_version: None,
        }
    }

    /// A set from validated parts, for the observation step: every key of
    /// `marks.keys` is a key of `entries`.
    pub(super) const fn from_parts(
        account_id: AccountId,
        entries: BTreeMap<KeyBytes, Entry>,
        marks: Marks,
        checkpoint: Checkpoint,
        observation_full_version: Option<u64>,
    ) -> Self {
        Self {
            account_id,
            entries,
            marks,
            checkpoint,
            observation_full_version,
        }
    }

    /// The highest floor and `compacted_count` the set observed.
    pub(super) const fn checkpoint(&self) -> Checkpoint {
        self.checkpoint
    }

    /// Whether the set revokes the key of `entry` by its floor alone: it does
    /// not hold the key, and its floor covers the `added_at` the entry gives
    /// it (spec section 3.10.4 point 7.2, `Checkpoint::covers`, the rule of
    /// `DeviceSet::revokes` for a key the set lacks).
    pub(super) fn revokes_by_its_floor(&self, entry: &Entry) -> bool {
        !self.entries.contains_key(&entry.key.serialize()) && self.checkpoint.covers(entry.added_at)
    }

    /// The account.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// How many keys the set holds (at most [`MAX_DEVICE_ENTRIES`]).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the set holds no key (nothing observed yet).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The highest list version that raised the `ObservationFull` notice, or
    /// `None` while it was never raised (ADR 0027 section 2.6).
    #[must_use]
    pub const fn observation_full_version(&self) -> Option<u64> {
        self.observation_full_version
    }

    /// What the set holds for `key`, with its device id, or `None` if no
    /// observed list showed it.
    #[must_use]
    pub fn status(&self, key: &DeviceAuthPublicKey) -> Option<(DeviceId, ObservedKeyState)> {
        self.entries
            .get(&key.serialize())
            .map(|entry| (entry.device_id, state_of(entry)))
    }

    /// Whether the set holds `key` as revoked: the one predicate of "this key
    /// is revoked in the observed set" (ADR 0027 section 2.1). A key no
    /// observed list showed is not revoked here; the set only denies, so a
    /// caller never reads a `false` as admitting the key.
    #[must_use]
    pub fn is_revoked(&self, key: &DeviceAuthPublicKey) -> bool {
        self.entries
            .get(&key.serialize())
            .is_some_and(Entry::is_revoked)
    }

    /// Every key the set holds as revoked, in ascending key order: the keys
    /// for which [`ObservedSet::is_revoked`] holds.
    #[must_use]
    pub fn revoked_keys(&self) -> Vec<DeviceAuthPublicKey> {
        self.entries
            .values()
            .filter(|entry| entry.is_revoked())
            .map(|entry| entry.key)
            .collect()
    }

    /// Every key with its device id and state, in ascending key order.
    #[must_use]
    pub fn keys(&self) -> Vec<(DeviceId, DeviceAuthPublicKey, ObservedKeyState)> {
        self.entries
            .values()
            .map(|entry| (entry.device_id, entry.key, state_of(entry)))
            .collect()
    }

    /// The entries, keyed, for the observation step.
    pub(super) const fn entry_map(&self) -> &BTreeMap<KeyBytes, Entry> {
        &self.entries
    }

    /// The displacement marks, for the observation step and the anchor check.
    pub(super) const fn marks(&self) -> &Marks {
        &self.marks
    }

    /// What the set holds for the key of `key_bytes`, for the observation
    /// step and the anchor check.
    pub(super) fn entry(&self, key_bytes: &KeyBytes) -> Option<&Entry> {
        self.entries.get(key_bytes)
    }

    /// The entries in the `DeviceList` record's form, in ascending key order
    /// (the input of the shared lookups of `device_join::stale`).
    pub(super) fn records(&self) -> Vec<DeviceEntry> {
        self.entries
            .values()
            .copied()
            .map(Entry::to_record)
            .collect()
    }

    /// The stored form of the module documentation. The set a profile stores
    /// is never empty (the observation step never makes an empty one but from
    /// an empty start, and the store writes nothing then).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_BYTES + self.entries.len() * ENTRY_BYTES);
        bytes.push(FORMAT);
        bytes.extend_from_slice(self.account_id.as_bytes());
        bytes.extend_from_slice(&self.checkpoint.floor.to_be_bytes());
        bytes.extend_from_slice(&self.checkpoint.compacted_count.to_be_bytes());
        // At most `MAX_DEVICE_ENTRIES`, which fits a `u16` (checked above).
        let count = u16::try_from(self.entries.len()).unwrap_or(u16::MAX);
        bytes.extend_from_slice(&count.to_be_bytes());
        for (key_bytes, entry) in &self.entries {
            bytes.extend_from_slice(key_bytes);
            bytes.push(entry.device_id.get());
            bytes.push(if entry.is_revoked() {
                STATE_REVOKED
            } else {
                STATE_LISTED
            });
            bytes.push(if self.marks.keys.contains(key_bytes) {
                MARK_SET
            } else {
                MARK_UNSET
            });
            bytes.extend_from_slice(&entry.added_at.to_be_bytes());
        }
        // At most 127 ids, the range of a device id.
        let own_id_count = u8::try_from(self.marks.own_key_ids.len()).unwrap_or(u8::MAX);
        bytes.push(own_id_count);
        bytes.extend(
            self.marks
                .own_key_ids
                .iter()
                .map(|device_id| device_id.get()),
        );
        bytes
    }

    /// Reads a stored set of `account_id` back, with every check of the
    /// module documentation, and attaches the version the `ObservationFull`
    /// notice stores (`None` when there is no such notice).
    ///
    /// # Errors
    ///
    /// [`ObservationError::InvalidObservedSet`] for any length, format,
    /// account, count, order, key, device id, state, mark or `added_at`
    /// problem (an `added_at` of 0), a floor of 0 with a count that is not 0
    /// or the reverse, an own key id set that is not strictly ascending ids,
    /// and for an
    /// `ObservationFull` version on a set below the cap (that notice is only
    /// raised once the set is full, so the two records disagree). Nothing is
    /// partially read.
    pub fn from_bytes(
        bytes: &[u8],
        account_id: &AccountId,
        observation_full_version: Option<u64>,
    ) -> Result<Self, ObservationError> {
        let invalid = |_| ObservationError::InvalidObservedSet;
        let (header, body) = bytes
            .split_at_checked(HEADER_BYTES)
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
        if format != [FORMAT]
            || stored_account != account_id.as_bytes()
            || !(1..=MAX_DEVICE_ENTRIES).contains(&count)
            || (observation_full_version.is_some() && count != MAX_DEVICE_ENTRIES)
        {
            return Err(ObservationError::InvalidObservedSet);
        }
        let (body, own_ids) = body
            .split_at_checked(count * ENTRY_BYTES)
            .ok_or(ObservationError::InvalidObservedSet)?;
        let mut entries = BTreeMap::new();
        let mut marks = Marks {
            keys: BTreeSet::new(),
            own_key_ids: own_key_ids_from(own_ids)?,
        };
        for chunk in body.as_chunks::<ENTRY_BYTES>().0 {
            let (entry, marked) = entry_from_chunk(chunk)?;
            let key_bytes = entry.key.serialize();
            if entries
                .last_key_value()
                .is_some_and(|(previous, _)| *previous >= key_bytes)
            {
                return Err(ObservationError::InvalidObservedSet);
            }
            if marked {
                marks.keys.insert(key_bytes);
            }
            entries.insert(key_bytes, entry);
        }
        Ok(Self::from_parts(
            *account_id,
            entries,
            marks,
            checkpoint,
            observation_full_version,
        ))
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

/// The state of one entry.
const fn state_of(entry: &Entry) -> ObservedKeyState {
    if entry.is_revoked() {
        ObservedKeyState::Revoked
    } else {
        ObservedKeyState::Listed
    }
}

/// One stored entry and whether its mark is set, with its key in canonical
/// form (ADR 0001 section 2.9), its id, state and mark in range and an
/// `added_at` of 1 or more.
fn entry_from_chunk(chunk: &[u8; ENTRY_BYTES]) -> Result<(Entry, bool), ObservationError> {
    let (key, rest) = chunk.split_at(DEVICE_AUTH_PUBLIC_KEY_BYTES);
    let (rest, added_at) = rest.split_at(3);
    let added_at = u64::from_be_bytes(
        added_at
            .try_into()
            .map_err(|_| ObservationError::InvalidObservedSet)?,
    );
    if added_at == 0 {
        return Err(ObservationError::InvalidObservedSet);
    }
    let (device_id, state, marked) = match *rest {
        [device_id, STATE_LISTED, MARK_UNSET] => (device_id, DeviceState::Listed, false),
        [device_id, STATE_LISTED, MARK_SET] => (device_id, DeviceState::Listed, true),
        [device_id, STATE_REVOKED, MARK_UNSET] => (device_id, DeviceState::Revoked, false),
        [device_id, STATE_REVOKED, MARK_SET] => (device_id, DeviceState::Revoked, true),
        _ => return Err(ObservationError::InvalidObservedSet),
    };
    let record = DeviceEntry {
        auth_public_key: key
            .try_into()
            .map_err(|_| ObservationError::InvalidObservedSet)?,
        device_id,
        state,
        added_at,
    };
    let entry = Entry::from_record(&record).map_err(|_| ObservationError::InvalidObservedSet)?;
    Ok((entry, marked))
}
