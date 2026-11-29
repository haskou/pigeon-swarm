// SPDX-License-Identifier: AGPL-3.0-only
//! `DeviceList`: the account's devices, and the merge of concurrent lists
//! (spec §3.1: additions are unioned, revocations too, and a revocation always
//! wins; the result is signed as version + 1).
//!
//! **Keyed by device key, not by device id** (ADR 0011 section 2.6). A list holds one entry per
//! device authentication key it carries: the id the key was added under, whether it is revoked,
//! and `added_at`, the version of the first list that listed it. A revocation is a tombstone on
//! the key, so a revoked key is never valid again under any id, while its id can be given to a new
//! device. Beside the entries a list carries a signed checkpoint (`checkpoint`, spec §3.10.4 point
//! 7): its floor revokes every key first listed below it that the list does not carry. The merge
//! is a join under both checkpoints (point 7.3), per key:
//!
//! ```text
//! (id a, revoked r, added_at t) ⊔ (id b, revoked s, added_at u) = (min(a, b), r or s, min(t, u))
//! x ⊔ absent = x, revoked when the absent side's floor is above added_at(x)
//! ```
//!
//! under the larger floor and the larger `compacted_count`, after which every tombstone below
//! the floor is dropped, so the result is canonical. Over lists that agree on each key's
//! `added_at` the merge is commutative, associative and idempotent, and a revoked key stays
//! revoked in every merge (proptests in `tests/it/identity_records_merge.rs`). A contact's reload
//! can also hold **pinned** keys (`reload`, `Entry::join`).
//!
//! **Which key holds an id** is a pure function of the set, computed when it
//! is read: among the keys that are not revoked and carry that id, the
//! largest (byte order) is **active** unless pinned (then no key is); the
//! others are **standby** (two devices linked concurrently under one id; the
//! loser sees `Standby`, revokes its own key and links again under a free id).
//! The view is computed from the merged set, so it never depends on the order
//! of merges.
//!
//! **Contacts join, never replace**:
//! [`VerifiedDeviceList::verify`] takes the list the verifier already holds and
//! returns the join, so an owner's newer but unmerged list cannot bring a
//! revoked key back. **The cap** ([`MAX_DEVICE_ENTRIES`]) is a cap per list:
//! at the cap a key is added only by compaction
//! ([`DeviceSet::add_compacting`], point 7.4: the tombstones below the new
//! floor are dropped and counted), and a revocation still works: it changes
//! an entry, it adds none.
//! **A list at or below the held version** still teaches its tombstones
//! ([`VerifiedDeviceList::learn_from_stale`], ADR 0011 section 2.6, merge list, point 6).
//!
//! **Why reusing an id is safe**: see the private `entry` module (decision S2, ADR 0011 section 2.6).
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use std::collections::BTreeMap;

use pigeon_proto::identity_records::{
    DeviceList, IdentityRecordFields, MAX_DEVICE_ENTRIES, RecordExtras, Signed,
};

pub mod allowed;
pub(in crate::identity_records) mod checkpoint;
mod entry;
mod learn;
mod merge;
pub mod observation;
pub mod reload;
pub mod statuses;

use self::checkpoint::Checkpoint;
use self::entry::{Entry, EntryState, KeyBytes};
use super::{AccountKeys, RecordCodec, RecordSigner, next_version, verify_decoded_with};
use crate::account::AccountId;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;

/// What a device key is, as read from a [`DeviceSet`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DeviceStatus {
    /// The key holds this id: it may register and read mailboxes (spec §3.2).
    Active(DeviceId),
    /// Not revoked, but a larger key holds the same id, or the key is pinned
    /// by a contact's reload (`reload`); not valid for anything. The device
    /// should revoke itself and link again.
    Standby(DeviceId),
    /// Revoked for good, under the id it had.
    Revoked(DeviceId),
}

/// The content of a `DeviceList`: every device key the account listed but
/// the tombstones its floor dropped, and its checkpoint (`checkpoint`).
/// Public data.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct DeviceSet {
    entries: BTreeMap<KeyBytes, Entry>,
    checkpoint: Checkpoint,
}

impl DeviceSet {
    /// An empty set (an account before its first device is listed).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a device (spec §3.2, linking step 4). An id whose holder was
    /// revoked can be given again; a key can be listed only once, ever.
    ///
    /// # Errors
    ///
    /// [`RecordError::DeviceKeyKnown`] if the key is already listed (active,
    /// standby or revoked: a revoked key never comes back);
    /// [`RecordError::DeviceIdTaken`] if a live key (pins too) holds the id;
    /// [`RecordError::DeviceListFull`] if the set already has
    /// [`MAX_DEVICE_ENTRIES`] entries (a revocation still works then: it
    /// changes an entry, it adds none).
    pub fn add(
        &mut self,
        device_id: DeviceId,
        key: DeviceAuthPublicKey,
    ) -> Result<(), RecordError> {
        let key_bytes = key.serialize();
        if self.entries.contains_key(&key_bytes) {
            return Err(RecordError::DeviceKeyKnown);
        }
        if self.entries.len() >= MAX_DEVICE_ENTRIES {
            return Err(RecordError::DeviceListFull);
        }
        if self.holder(device_id).is_some() {
            return Err(RecordError::DeviceIdTaken(device_id.get()));
        }
        self.entries
            .insert(key_bytes, Entry::listed(key, device_id));
        Ok(())
    }

    /// Revokes a device key for good (spec §3.2). Revoking a revoked key
    /// changes nothing. A key first listed below the floor leaves the set
    /// when it is signed or joined: the floor then revokes it.
    ///
    /// # Errors
    ///
    /// [`RecordError::UnknownDevice`] if the key is not listed.
    pub fn revoke(&mut self, key: &DeviceAuthPublicKey) -> Result<(), RecordError> {
        let entry = self
            .entries
            .get_mut(&key.serialize())
            .ok_or(RecordError::UnknownDevice)?;
        entry.state = EntryState::Revoked;
        Ok(())
    }

    /// The merge of spec §3.1: the union of both sets, joined per key under
    /// both checkpoints (module documentation, spec §3.10.4 point 7.3).
    /// Commutative, associative and idempotent over sets that agree on the
    /// `added_at` of each key.
    ///
    /// # Errors
    ///
    /// [`RecordError::DeviceListFull`] if the union has more than
    /// [`MAX_DEVICE_ENTRIES`] keys: it could not be signed.
    pub fn merge(&self, other: &Self) -> Result<Self, RecordError> {
        let merged = merge::join(self, other);
        if merged.entries.len() > MAX_DEVICE_ENTRIES {
            return Err(RecordError::DeviceListFull);
        }
        Ok(merged)
    }

    /// What `key` is, or `None` if the account never listed it.
    #[must_use]
    pub fn status(&self, key: &DeviceAuthPublicKey) -> Option<DeviceStatus> {
        let entry = self.entries.get(&key.serialize())?;
        Some(if entry.is_revoked() {
            DeviceStatus::Revoked(entry.device_id)
        } else if self.active_key(entry.device_id) == Some(entry.key) {
            DeviceStatus::Active(entry.device_id)
        } else {
            DeviceStatus::Standby(entry.device_id)
        })
    }

    /// The key that holds `device_id`: the largest key listed under it that
    /// is not revoked, or `None` if there is none or it is pinned.
    #[must_use]
    pub fn active_key(&self, device_id: DeviceId) -> Option<DeviceAuthPublicKey> {
        self.holder(device_id)
            .filter(|entry| !entry.is_pinned())
            .map(|entry| entry.key)
    }

    /// The winner of `device_id`: the largest live key under it, pinned or not
    /// (the map is in ascending key order, so the last match).
    fn holder(&self, device_id: DeviceId) -> Option<&Entry> {
        self.entries
            .values()
            .rfind(|entry| !entry.is_revoked() && entry.device_id == device_id)
    }

    /// The active devices and their keys, in ascending id order.
    #[must_use]
    pub fn active(&self) -> Vec<(DeviceId, DeviceAuthPublicKey)> {
        let mut holders: BTreeMap<DeviceId, &Entry> = BTreeMap::new();
        for entry in self.entries.values().filter(|entry| !entry.is_revoked()) {
            // Ascending key order: a later key with the same id is larger.
            holders.insert(entry.device_id, entry);
        }
        let listed = holders.into_values().filter(|entry| !entry.is_pinned());
        listed.map(|entry| (entry.device_id, entry.key)).collect()
    }

    /// The revoked keys, in ascending key order.
    #[must_use]
    pub fn revoked(&self) -> Vec<DeviceAuthPublicKey> {
        self.entries
            .values()
            .filter(|entry| entry.is_revoked())
            .map(|entry| entry.key)
            .collect()
    }

    /// The checkpoint floor (spec §3.10.4 point 7): every key first listed
    /// below it that the set does not hold is revoked; 0 when no compaction
    /// reached this set.
    #[must_use]
    pub const fn floor(&self) -> u64 {
        self.checkpoint.floor
    }

    /// How many tombstones the compactions of the account dropped, as far as
    /// the lists of this set show (a lower bound, spec §3.10.4 point 7.3).
    #[must_use]
    pub const fn compacted_count(&self) -> u32 {
        self.checkpoint.compacted_count
    }

    /// The version of the first list that listed `key`, or `None` when the
    /// set does not hold it; `u64::MAX` for an owner's addition that no list
    /// signed yet.
    #[must_use]
    pub fn added_at(&self, key: &DeviceAuthPublicKey) -> Option<u64> {
        self.entries
            .get(&key.serialize())
            .map(|entry| entry.added_at)
    }

    /// Whether this set revokes `key`, first listed at `added_at`: a tombstone
    /// of the set, or a key the set does not hold whose `added_at` is below
    /// its floor (spec §3.10.4 point 7.2). The one rule for "a list revoked
    /// K": every path that asks it calls this function.
    #[must_use]
    pub fn revokes(&self, key: &DeviceAuthPublicKey, added_at: u64) -> bool {
        self.entries
            .get(&key.serialize())
            .map_or(self.checkpoint.covers(added_at), Entry::is_revoked)
    }

    /// Adds a device as [`Self::add`] does; when the set is at
    /// [`MAX_DEVICE_ENTRIES`], it first compacts under `floor`, the version of
    /// the base of the signer's join: every tombstone first listed below it is
    /// dropped and counted (spec §3.10.4 point 7.4). The one compaction rule.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::add`], the set unchanged: a key the set holds is
    /// [`RecordError::DeviceKeyKnown`] before any compaction, a tombstone
    /// below the floor included; [`RecordError::DeviceListFull`] when no
    /// tombstone is below the floor or the count would pass `u32::MAX`.
    pub fn add_compacting(
        &mut self,
        device_id: DeviceId,
        key: DeviceAuthPublicKey,
        floor: u64,
    ) -> Result<(), RecordError> {
        if self.entries.len() < MAX_DEVICE_ENTRIES || self.entries.contains_key(&key.serialize()) {
            return self.add(device_id, key);
        }
        let floor = floor.max(self.checkpoint.floor);
        let below = Checkpoint {
            floor,
            compacted_count: self.checkpoint.compacted_count,
        };
        let dropped: Vec<KeyBytes> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.is_revoked() && below.covers(entry.added_at))
            .map(|(key_bytes, _)| *key_bytes)
            .collect();
        let compacted_count = u32::try_from(dropped.len())
            .ok()
            .and_then(|count| self.checkpoint.compacted_count.checked_add(count))
            .ok_or(RecordError::DeviceListFull)?;
        let mut compacted = self.clone();
        for key_bytes in &dropped {
            compacted.entries.remove(key_bytes);
        }
        compacted.checkpoint = Checkpoint {
            floor,
            compacted_count,
        };
        // With nothing dropped the copy is still at the cap, and `add`
        // refuses it as full; `self` is replaced only after a success.
        compacted.add(device_id, key)?;
        *self = compacted;
        Ok(())
    }
}

/// A device that a verified `DeviceList` lists as the active holder of its
/// id: the account, the id and the device key. The only way to name a peer
/// for a device-bound session (`Session::initiate_to_device_with_registration_id`,
/// `Session::accept_from_device`; decision S2): its libsignal address includes
/// the key, so a new holder of a reused id is a new address. Made only by
/// [`VerifiedDeviceList::active_device`] and `DeviceListJoin::active_device`.
/// Public data.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RemoteDevice {
    account_id: AccountId,
    device_id: DeviceId,
    key: DeviceAuthPublicKey,
}

impl RemoteDevice {
    /// The account.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The device id.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The device authentication key.
    #[must_use]
    pub const fn key(&self) -> &DeviceAuthPublicKey {
        &self.key
    }
}

/// What a verifier learns from a `DeviceList` that is not newer than the one
/// it holds ([`VerifiedDeviceList::learn_from_stale`]). Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum StaleListOutcome {
    /// The list revokes nothing the held list does not already have (or has
    /// no room for). No signature was verified.
    NothingNew,
    /// The list is signed by the account and revokes something new: the held
    /// list with only those tombstones applied, at the held version.
    Learned(VerifiedDeviceList),
    /// The list is newer than the held one: not for this step. The caller
    /// calls [`VerifiedDeviceList::verify`]. No signature was verified.
    NotStale,
}

/// A `DeviceList` whose canonical form, keys, account, version and both
/// signatures were checked. Public data.
///
/// Its extras (spec §3.10.3) are those of the list whose version it carries:
/// the received list's after a join, the held list's after a stale lesson or a
/// reload.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifiedDeviceList {
    account_id: AccountId,
    version: u64,
    devices: DeviceSet,
    extras: RecordExtras,
}

impl VerifiedDeviceList {
    /// Verifies a received `DeviceList` against the account's keys (from a
    /// verified `IdentityDoc` or the account's own signer) and **joins** it to
    /// the list this verifier already holds for the account, `known`. Every
    /// device key must be canonical, the record must belong to `keys`'
    /// account, its version must be newer than `known`'s (spec §3.1), and both
    /// signatures must verify.
    ///
    /// The result is `known`'s devices merged with the received ones, never the received ones alone
    /// (ADR 0011 section 2.6, merge list, point 4): an owner device may publish a higher version
    /// that did not see a revocation yet, and replacing would bring the revoked key back. The
    /// result carries the received version and the received extras. If the join would pass [`MAX_DEVICE_ENTRIES`] (pins
    /// count), the result is `known` with the received tombstones applied by the rule of
    /// [`Self::learn_from_stale`], no listed key added and no pin lifted (a revocation it has room
    /// for is never lost).
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] if `known` is another account's list;
    /// otherwise the first check that fails, as a [`RecordError`].
    pub fn verify(
        bytes: &[u8],
        keys: &AccountKeys,
        known: Option<&Self>,
    ) -> Result<Self, RecordError> {
        Self::verify_with(bytes, keys, known, || Ok(()))
    }

    /// The body of [`Self::verify`], with `before_signature` called right before
    /// the first signature (`DeviceListJoin::accept_gated`).
    pub(super) fn verify_with<R: From<RecordError>>(
        bytes: &[u8],
        keys: &AccountKeys,
        known: Option<&Self>,
        before_signature: impl FnOnce() -> Result<(), R>,
    ) -> Result<Self, R> {
        if known.is_some_and(|known| known.account_id != keys.account_id) {
            return Err(RecordError::WrongAccount.into());
        }
        let signed: Signed<DeviceList> =
            <DeviceList as RecordCodec>::decode(bytes).map_err(RecordError::from)?;
        let received = DeviceSet::from_list(&signed.fields)?;
        let known_version = known.map(|known| known.version);
        verify_decoded_with(&signed, keys, None, known_version, before_signature)?;
        let devices = merge::join_known(known.map(|known| &known.devices), received)?;
        let Signed { fields, .. } = signed;
        Ok(Self {
            account_id: keys.account_id,
            version: fields.version,
            devices,
            extras: fields.extras,
        })
    }

    /// A list from stored parts (the node's join state, `device_join`, which
    /// holds no pins and no extras).
    pub(super) const fn stored(account_id: AccountId, version: u64, devices: DeviceSet) -> Self {
        Self {
            account_id,
            version,
            devices,
            extras: RecordExtras::empty(),
        }
    }

    /// This list with no extras: a node's join, which signs no list and reads
    /// no extension, keeps none (its stored state has no room for them).
    pub(super) fn without_extras(self) -> Self {
        Self {
            extras: RecordExtras::empty(),
            ..self
        }
    }

    /// Learns the tombstones of a received `DeviceList` whose version is at or
    /// below the held list's (ADR 0011 section 2.6, merge list, point 6; the client side
    /// of ADR 0014 section 2.4, and the same code as
    /// `DeviceListJoin::learn_from_stale`): `held` is the list this verifier
    /// holds for the account, `keys` the account's keys.
    ///
    /// The caller applies the format ratchet of ADR 0014 section 2.9 first.
    /// A version above `held`'s is [`StaleListOutcome::NotStale`] (call
    /// [`Self::verify`]). With no new tombstone the answer is
    /// [`StaleListOutcome::NothingNew`] and **no signature is verified**.
    /// Otherwise both signatures are checked, `XEdDSA` first.
    /// [`StaleListOutcome::Learned`] is `held` with only those tombstones
    /// applied, at the held version: no listed key, addition, id or version
    /// of the stale list is taken.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] if `held` or the list is not the
    /// account of `keys`; the decoding errors of a received list;
    /// [`RecordError::InvalidSignature`] if the list has a new tombstone and
    /// a signature does not verify. Nothing is learned on error.
    pub fn learn_from_stale(
        bytes: &[u8],
        keys: &AccountKeys,
        held: &Self,
    ) -> Result<StaleListOutcome, RecordError> {
        learn::learn_from_stale(bytes, keys, held)
    }

    /// The held list with `revoked` applied as tombstones at the held version
    /// (the stale step's `with_tombstones`): a listed key becomes revoked and
    /// keeps its id; an unknown key is added as revoked under the given id and
    /// never becomes active.
    ///
    /// **No signature is checked: the caller vouches for `revoked`.** It must
    /// be a set the verifier's own profile stored (SQLCipher-protected) after
    /// [`Self::learn_from_stale`] verified both signatures, never one from the
    /// network or a peer.
    ///
    /// # Errors
    ///
    /// [`RecordError::DeviceListFull`] if the result passes [`MAX_DEVICE_ENTRIES`].
    pub fn with_trusted_revocations(
        &self,
        revoked: &[(DeviceId, DeviceAuthPublicKey)],
    ) -> Result<Self, RecordError> {
        learn::with_trusted_revocations(self, revoked)
    }

    /// The account.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The record version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The devices.
    #[must_use]
    pub const fn devices(&self) -> &DeviceSet {
        &self.devices
    }

    /// The capabilities and extensions, as signed (spec §3.10.3).
    #[must_use]
    pub const fn extras(&self) -> &RecordExtras {
        &self.extras
    }

    /// The active holder of `device_id`, as a peer for a device-bound
    /// session, or `None` if no active key holds the id.
    #[must_use]
    pub fn active_device(&self, device_id: DeviceId) -> Option<RemoteDevice> {
        self.devices.active_key(device_id).map(|key| RemoteDevice {
            account_id: self.account_id,
            device_id,
            key,
        })
    }

    /// Merges two concurrent lists of one account (spec §3.1): the merged
    /// devices and the version to sign them as, one above the higher of the two.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] for lists of two accounts;
    /// [`RecordError::VersionExhausted`] if the higher version is `u64::MAX`;
    /// [`RecordError::DeviceListFull`] if the union passes the cap.
    pub fn merge(&self, other: &Self) -> Result<(DeviceSet, u64), RecordError> {
        if self.account_id != other.account_id {
            return Err(RecordError::WrongAccount);
        }
        let version = next_version(self.version.max(other.version))?;
        Ok((self.devices.merge(&other.devices)?, version))
    }
}

impl RecordSigner<'_> {
    /// Signs a `DeviceList` of `version` with `devices`. `replaces` holds the
    /// account's lists this one replaces (the kept, held and fetched inputs of
    /// a merge; empty for the first list): the unknown capabilities and
    /// unknown non-critical extensions of the base are carried into the new
    /// list byte-exact (spec §3.10.3, writer carry-forward). The base is the
    /// input of highest version and, on a tie, the one whose rebuilt signed
    /// message is larger in byte order, so two devices that merge the same
    /// inputs sign the same extras whatever their order.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] when an input of `replaces` is another
    /// account's list; [`RecordError::Internal`] if a library refuses to sign,
    /// or `devices` holds a pin (a contact's reload state, never an owner's
    /// list).
    pub fn device_list(
        &self,
        version: u64,
        devices: &DeviceSet,
        replaces: &[&VerifiedDeviceList],
    ) -> Result<Vec<u8>, RecordError> {
        if devices.holds_a_pin() {
            return Err(RecordError::Internal);
        }
        let extras = self
            .carried_extras::<DeviceList>(replaces.iter().map(|list| &list.account_id), || {
                Ok(carry_forward_base(replaces)?.map(|base| &base.extras))
            })?;
        self.sign(devices.list_fields(*self.keys().account_id(), version, extras))
    }
}

/// The input of `lists` whose extras a new list carries (spec §3.10.3): the
/// highest version, then the larger rebuilt signed message in byte order.
fn carry_forward_base<'list>(
    lists: &[&'list VerifiedDeviceList],
) -> Result<Option<&'list VerifiedDeviceList>, RecordError> {
    let ranked = lists
        .iter()
        .map(|&list| Ok(((list.version, list.rebuilt_signed_message()?), list)))
        .collect::<Result<Vec<_>, RecordError>>()?;
    Ok(ranked
        .into_iter()
        .max_by(|(rank, _), (other, _)| rank.cmp(other))
        .map(|(_, list)| list))
}

impl DeviceSet {
    /// The fields of the `DeviceList` of `account_id` at `version` that signs
    /// this set ([`Self::signed_at`]): its checkpoint, its entries and
    /// `extras`.
    pub(in crate::identity_records) fn list_fields(
        &self,
        account_id: AccountId,
        version: u64,
        extras: RecordExtras,
    ) -> DeviceList {
        let signed = self.signed_at(version);
        DeviceList {
            account_id: *account_id.as_bytes(),
            version,
            floor: signed.floor(),
            compacted_count: signed.compacted_count(),
            devices: signed.entries(),
            extras,
        }
    }
}

impl VerifiedDeviceList {
    /// The signed message of a `DeviceList` with this list's account, version,
    /// devices and extras.
    fn rebuilt_signed_message(&self) -> Result<Vec<u8>, RecordError> {
        Ok(self
            .devices
            .list_fields(self.account_id, self.version, self.extras.clone())
            .signed_message()?)
    }
}
