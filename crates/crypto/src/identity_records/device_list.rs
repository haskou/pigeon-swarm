// SPDX-License-Identifier: AGPL-3.0-only
//! `DeviceList`: the account's devices, and the merge of concurrent lists
//! (spec §3.1: additions are unioned, revocations too, and a revocation always
//! wins; the result is signed as version + 1).
//!
//! **Keyed by device key, not by device id** (PS-020 decision Q3, ADR 0011
//! section 2.6). The list holds one entry per device authentication key ever
//! listed: the id it was added under and whether it is revoked. A revocation
//! is a tombstone on the key, so a revoked key is never valid again under any
//! id, while its id can be given to a new device. The merge is a join, per key:
//!
//! ```text
//! (id a, revoked r) ⊔ (id b, revoked s) = (min(a, b), r or s)
//! x ⊔ absent = x
//! ```
//!
//! a product of two semilattices (minimum, logical or), so the merge is
//! commutative, associative and idempotent, and a revoked key stays revoked
//! in every merge (proptests in `tests/identity_records_merge.rs`).
//!
//! **Which key holds an id** is a pure function of the set, computed when it
//! is read: among the keys that are not revoked and carry that id, the
//! largest (byte order) is **active**; the others are **standby** (two
//! devices linked concurrently under one id; the loser sees `Standby`,
//! revokes its own key and links again under a free id). Because the view is
//! computed from the merged set, it never depends on the order of merges.
//!
//! **Contacts join, never replace** (security-lead finding on PS-020):
//! [`VerifiedDeviceList::verify`] takes the list the verifier already holds and
//! returns the join, so an owner's newer but unmerged list cannot bring a
//! revoked key back. **At the cap** ([`MAX_DEVICE_ENTRIES`]) nothing can be
//! added, but a revocation still can: it changes an entry, it adds none.
//!
//! **Why reusing an id is safe** (decision S2, ADR 0011 section 2.6):
//! libsignal finds a session by (name, device id) and, on send, checks only
//! the remote identity key, which every device of an account shares
//! (`message_encrypt`, `rust/protocol/src/session_management.rs` at
//! `b2a5c30`). A device-bound session is opened with a [`RemoteDevice`], whose
//! libsignal address name includes a hash of the device key, so a session
//! opened with the revoked holder of an id is never found for the new holder.

use std::collections::BTreeMap;

use pigeon_proto::identity_records::{
    DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceEntry, DeviceList, DeviceState, MAX_DEVICE_ENTRIES, Signed,
};

use super::{AccountKeys, RecordCodec, RecordSigner, next_version, verify_decoded};
use crate::account::AccountId;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;

/// The bytes of a device key, the order of the list.
type KeyBytes = [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES];

/// What a device key is, as read from a [`DeviceSet`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DeviceStatus {
    /// The key holds this id: it may register and read mailboxes (spec §3.2).
    Active(DeviceId),
    /// Not revoked, but a larger key holds the same id; not valid for
    /// anything until that key is revoked. The device should revoke itself
    /// and link again.
    Standby(DeviceId),
    /// Revoked for good, under the id it had.
    Revoked(DeviceId),
}

/// One key's entry: the id it was added under and its tombstone flag.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Entry {
    key: DeviceAuthPublicKey,
    device_id: DeviceId,
    revoked: bool,
}

impl Entry {
    /// The join of two entries of one key (module documentation).
    fn join(self, other: Self) -> Self {
        Self {
            key: self.key,
            device_id: self.device_id.min(other.device_id),
            revoked: self.revoked || other.revoked,
        }
    }
}

/// The content of a `DeviceList`: every device key the account ever listed.
/// Public data.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct DeviceSet(BTreeMap<KeyBytes, Entry>);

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
    /// [`RecordError::DeviceIdTaken`] if an active key holds the id;
    /// [`RecordError::DeviceListFull`] if the set already has
    /// [`MAX_DEVICE_ENTRIES`] entries (a revocation still works then: it
    /// changes an entry, it adds none).
    pub fn add(
        &mut self,
        device_id: DeviceId,
        key: DeviceAuthPublicKey,
    ) -> Result<(), RecordError> {
        let key_bytes = key.serialize();
        if self.0.contains_key(&key_bytes) {
            return Err(RecordError::DeviceKeyKnown);
        }
        if self.0.len() >= MAX_DEVICE_ENTRIES {
            return Err(RecordError::DeviceListFull);
        }
        if self.active_key(device_id).is_some() {
            return Err(RecordError::DeviceIdTaken(device_id.get()));
        }
        self.0.insert(
            key_bytes,
            Entry {
                key,
                device_id,
                revoked: false,
            },
        );
        Ok(())
    }

    /// Revokes a device key for good (spec §3.2). Revoking a revoked key
    /// changes nothing.
    ///
    /// # Errors
    ///
    /// [`RecordError::UnknownDevice`] if the key is not listed.
    pub fn revoke(&mut self, key: &DeviceAuthPublicKey) -> Result<(), RecordError> {
        let entry = self
            .0
            .get_mut(&key.serialize())
            .ok_or(RecordError::UnknownDevice)?;
        entry.revoked = true;
        Ok(())
    }

    /// The merge of spec §3.1: the union of both sets, joined per key
    /// (module documentation). Commutative, associative and idempotent.
    ///
    /// # Errors
    ///
    /// [`RecordError::DeviceListFull`] if the union has more than
    /// [`MAX_DEVICE_ENTRIES`] keys: it could not be signed.
    pub fn merge(&self, other: &Self) -> Result<Self, RecordError> {
        let merged = self.join(other);
        if merged.0.len() > MAX_DEVICE_ENTRIES {
            return Err(RecordError::DeviceListFull);
        }
        Ok(merged)
    }

    /// The join without the cap.
    fn join(&self, other: &Self) -> Self {
        let mut merged = self.0.clone();
        for (key_bytes, entry) in &other.0 {
            merged
                .entry(*key_bytes)
                .and_modify(|current| *current = current.join(*entry))
                .or_insert(*entry);
        }
        Self(merged)
    }

    /// This set with every key that `other` revokes revoked too, and nothing
    /// added: the fallback of a contact whose join would pass the cap
    /// ([`VerifiedDeviceList::verify`]). A revocation is never lost; an
    /// addition the contact cannot hold is not trusted.
    fn with_revocations_of(&self, other: &Self) -> Self {
        let mut updated = self.0.clone();
        for (key_bytes, entry) in &mut updated {
            if other.0.get(key_bytes).is_some_and(|theirs| theirs.revoked) {
                entry.revoked = true;
            }
        }
        Self(updated)
    }

    /// What `key` is, or `None` if the account never listed it.
    #[must_use]
    pub fn status(&self, key: &DeviceAuthPublicKey) -> Option<DeviceStatus> {
        let entry = self.0.get(&key.serialize())?;
        Some(if entry.revoked {
            DeviceStatus::Revoked(entry.device_id)
        } else if self.active_key(entry.device_id) == Some(entry.key) {
            DeviceStatus::Active(entry.device_id)
        } else {
            DeviceStatus::Standby(entry.device_id)
        })
    }

    /// The key that holds `device_id`: the largest key listed under it that
    /// is not revoked.
    #[must_use]
    pub fn active_key(&self, device_id: DeviceId) -> Option<DeviceAuthPublicKey> {
        // The map is in ascending key order, so the last match is the largest.
        self.0
            .values()
            .rfind(|entry| !entry.revoked && entry.device_id == device_id)
            .map(|entry| entry.key)
    }

    /// The active devices and their keys, in ascending id order.
    #[must_use]
    pub fn active(&self) -> Vec<(DeviceId, DeviceAuthPublicKey)> {
        let mut holders: BTreeMap<DeviceId, DeviceAuthPublicKey> = BTreeMap::new();
        for entry in self.0.values().filter(|entry| !entry.revoked) {
            // Ascending key order: a later key with the same id is larger.
            holders.insert(entry.device_id, entry.key);
        }
        holders.into_iter().collect()
    }

    /// The revoked keys, in ascending key order.
    #[must_use]
    pub fn revoked(&self) -> Vec<DeviceAuthPublicKey> {
        self.0
            .values()
            .filter(|entry| entry.revoked)
            .map(|entry| entry.key)
            .collect()
    }

    /// The record entries, in ascending key order (the order the layout needs).
    pub(super) fn entries(&self) -> Vec<DeviceEntry> {
        self.0
            .values()
            .map(|entry| DeviceEntry {
                auth_public_key: entry.key.serialize(),
                device_id: entry.device_id.get(),
                state: if entry.revoked {
                    DeviceState::Revoked
                } else {
                    DeviceState::Listed
                },
            })
            .collect()
    }

    /// The set of decoded entries, with every key validated (ADR 0001 section
    /// 2.9 point 4: device keys get the identity key's canonical-form check).
    pub(super) fn from_entries(entries: &[DeviceEntry]) -> Result<Self, RecordError> {
        let mut set = BTreeMap::new();
        for entry in entries {
            let key = DeviceAuthPublicKey::from_serialized(&entry.auth_public_key)
                .map_err(|_| RecordError::InvalidKey)?;
            let device_id = DeviceId::new(entry.device_id).map_err(|_| RecordError::InvalidKey)?;
            set.insert(
                key.serialize(),
                Entry {
                    key,
                    device_id,
                    revoked: entry.state == DeviceState::Revoked,
                },
            );
        }
        Ok(Self(set))
    }
}

/// A device that a verified `DeviceList` lists as the active holder of its
/// id: the account, the id and the device key. The only way to name a peer
/// for a device-bound session (`Session::initiate_to_device`,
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

/// A `DeviceList` whose canonical form, keys, account, version and both
/// signatures were checked. Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifiedDeviceList {
    account_id: AccountId,
    version: u64,
    devices: DeviceSet,
}

impl VerifiedDeviceList {
    /// Verifies a received `DeviceList` against the account's keys (from a
    /// verified `IdentityDoc` or the account's own signer) and **joins** it to
    /// the list this verifier already holds for the account, `known`. Every
    /// device key must be canonical, the record must belong to `keys`'
    /// account, its version must be newer than `known`'s (spec §3.1), and both
    /// signatures must verify.
    ///
    /// The result is `known`'s devices merged with the received ones, never
    /// the received ones alone (security-lead finding on PS-020; ADR 0011
    /// section 2.6 point 4): an owner device may publish a higher version that
    /// did not see a revocation yet, and replacing would bring the revoked key
    /// back. The result carries the received version. If the join would pass
    /// [`MAX_DEVICE_ENTRIES`], the result is `known` with the received
    /// revocations applied and no key added (a revocation is never lost).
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
        if known.is_some_and(|known| known.account_id != keys.account_id) {
            return Err(RecordError::WrongAccount);
        }
        let signed: Signed<DeviceList> = <DeviceList as RecordCodec>::decode(bytes)?;
        let received = DeviceSet::from_entries(&signed.fields.devices)?;
        verify_decoded(&signed, keys, None, known.map(|known| known.version))?;
        let devices = match known {
            None => received,
            Some(known) => known
                .devices
                .merge(&received)
                .unwrap_or_else(|_| known.devices.with_revocations_of(&received)),
        };
        Ok(Self {
            account_id: keys.account_id,
            version: signed.fields.version,
            devices,
        })
    }

    /// A list from stored parts (the node's join state, `device_join`).
    pub(super) const fn stored(account_id: AccountId, version: u64, devices: DeviceSet) -> Self {
        Self {
            account_id,
            version,
            devices,
        }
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
    /// Signs a `DeviceList` of `version` with `devices`.
    ///
    /// # Errors
    ///
    /// [`RecordError::Internal`] if a library refuses to sign.
    pub fn device_list(&self, version: u64, devices: &DeviceSet) -> Result<Vec<u8>, RecordError> {
        self.sign(DeviceList {
            account_id: *self.keys().account_id().as_bytes(),
            version,
            devices: devices.entries(),
        })
    }
}
