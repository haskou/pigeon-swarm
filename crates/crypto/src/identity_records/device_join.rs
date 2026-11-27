// SPDX-License-Identifier: AGPL-3.0-only
//! The node's view of an account's devices (ADR 0014 section 2.4.1): the join of every
//! `DeviceList` the node accepted, never the latest list alone, kept as persistent state next to
//! the stored record; the node serves the signed bytes of the highest accepted version unchanged.
//! An owner device may publish a higher version that did not see a revocation (ADR 0011 section
//! 2.6, merge list, point 4), so [`DeviceListJoin::accept`] verifies a list as a contact does and
//! **refuses** (`CONFLICT`) one that lists as not revoked a key the join holds as revoked: a
//! revoked key is never an active writer on the node, in any order of arrival.
//!
//! A refused list teaches its new tombstones and nothing else, at the same version: no listed key
//! (a revived key stays revoked), addition, id, version or merge (ADR 0014 section 2.4.1,
//! "Revocations carried by a list refused as `CONFLICT`" and "Revocations that arrive below the
//! floor"). A `CONFLICT` list adds no signature work. [`DeviceListJoin::learn_from_stale`] runs the
//! cheap checks first (canonical decode, key forms, account; a newer list is
//! [`StaleOutcome::NotStale`]), then the new tombstones (none: [`StaleOutcome::NothingNew`], no
//! signature verified), then both signatures, `XEdDSA` first; a list whose signature fails teaches
//! nothing. Both steps are pure on `current`, which the node re-reads in the transaction that
//! stores the result, so two concurrent lists with one tombstone apply it once. Only the `.v1`
//! signing domain verifies here; the node refuses another format before this call (ADR 0014 section
//! 2.9). `order_tests` is the order proptest of ADR 0014 section 5 F4: no key a received list
//! revokes (both signatures verify, whatever the answer) is ever active, and with the merge in the
//! set the final join is the same.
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
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, DeviceEntry, DeviceList, DeviceState};

use self::stale::{new_tombstones, with_tombstones};
use super::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};
use super::{AccountKeys, RecordCodec, verify_decoded_with};
use crate::account::AccountId;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;
use crate::signature_gate::{Gated, Slot};

// The layout and the planted steps of the tests below `device_join`.
#[cfg(test)]
use self::state::{ENTRY_BYTES, HEADER_BYTES};
#[cfg(test)]
use super::verify_decoded;
#[cfg(test)]
use pigeon_proto::identity_records::{DEVICE_AUTH_PUBLIC_KEY_BYTES, MAX_DEVICE_ENTRIES};

/// What a node learns from a `DeviceList` that is not newer than its floor
/// ([`DeviceListJoin::learn_from_stale`]). Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum StaleOutcome {
    /// The list revokes nothing the join does not already hold (or has no
    /// room for). No signature was verified. The node answers `STALE`.
    NothingNew,
    /// The list is signed by the account and revokes something new: the join
    /// with those tombstones applied, at the same version. The node stores it
    /// and purges what stopped being active ([`DeviceListJoin::no_longer_active`]);
    /// it still answers `STALE`.
    Learned(DeviceListJoin),
    /// The list is newer than the join: not for this step. The node calls
    /// [`DeviceListJoin::accept`]. No signature was verified.
    NotStale,
}

/// What a node does with a `DeviceList` above its floor whose signatures
/// verify ([`DeviceListJoin::accept`]). Public data. The variants keep an
/// accepted list apart from a refused one, so a caller cannot store the join of
/// a refused list as an accepted record.
#[derive(Clone, PartialEq, Eq, Debug)]
#[must_use = "a refused list must still be answered, and a learned join stored"]
pub enum AcceptOutcome {
    /// The list is accepted: the join with it. The node stores the record and
    /// this join, and purges what stopped being active
    /// ([`DeviceListJoin::no_longer_active`]).
    Accepted(DeviceListJoin),
    /// The list lists as not revoked a key the join holds as revoked and
    /// revokes nothing new: refused as `CONFLICT`, nothing to store.
    Conflict,
    /// Refused as `CONFLICT` as well, and it revokes something new: the join
    /// with only those tombstones applied, at the same version. The node
    /// stores this join (never the list or the merge) and purges what stopped
    /// being active; it still answers `CONFLICT`, with no `current`.
    ConflictLearned(DeviceListJoin),
}

/// The join of every `DeviceList` a node accepted for one account. Public data.
/// It keeps no extras (spec §3.10.3): a node signs no list and reads no
/// extension, and an unknown critical one was refused at decode.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceListJoin(VerifiedDeviceList);

impl DeviceListJoin {
    /// Verifies a received `DeviceList` against the account's keys (from the
    /// node's stored, verified `IdentityDoc`) and joins it to `current`, the
    /// node's join for the account (`None` before its first list).
    ///
    /// The checks of [`VerifiedDeviceList::verify`] (canonical form, keys,
    /// account, a version above `current`'s, both signatures, `XEdDSA` first),
    /// then the revival rule, then the join. A list that lists as not revoked a
    /// key `current` holds as revoked is refused (`CONFLICT`): the outcome is
    /// [`AcceptOutcome::Conflict`], or [`AcceptOutcome::ConflictLearned`] with
    /// the list's new tombstones applied when it revokes something the join
    /// lacks (module documentation; ADR 0014 section 2.4.1). The idempotent case (a
    /// list byte-identical to the stored one) is the node's, before this call
    /// (ADR 0014 section 2.9).
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] if `current` is another account's;
    /// otherwise the first check that fails, as for
    /// [`VerifiedDeviceList::verify`]. A list that fails a check teaches
    /// nothing. A revival is not an error: it is an [`AcceptOutcome`].
    pub fn accept(
        bytes: &[u8],
        keys: &AccountKeys,
        current: Option<&Self>,
    ) -> Result<AcceptOutcome, RecordError> {
        Self::accept_with(bytes, keys, current, || Ok(()))
    }

    /// [`Self::accept`] with `slot` asked right before the first signature. A
    /// list that turns out to be a `CONFLICT` holds its permit too: the revival
    /// is found after the signatures.
    ///
    /// # Errors
    ///
    /// [`Gated::Busy`] when the gate is full, with no signature run; otherwise
    /// [`Gated::Refused`] with the error of [`Self::accept`].
    pub fn accept_gated(
        bytes: &[u8],
        keys: &AccountKeys,
        current: Option<&Self>,
        slot: &mut Slot<'_>,
    ) -> Result<AcceptOutcome, Gated<RecordError>> {
        Self::accept_with(bytes, keys, current, || slot.before_signature())
    }

    /// The one body of [`Self::accept`] and [`Self::accept_gated`].
    fn accept_with<R: From<RecordError>>(
        bytes: &[u8],
        keys: &AccountKeys,
        current: Option<&Self>,
        before_signature: impl FnOnce() -> Result<(), R>,
    ) -> Result<AcceptOutcome, R> {
        let known = current.map(|join| &join.0);
        let joined =
            VerifiedDeviceList::verify_with(bytes, keys, known, before_signature)?.without_extras();
        Ok(Self::decide(bytes, joined, current)?)
    }

    /// The revival rule of [`Self::accept`], for a list whose signatures verified
    /// and its join.
    fn decide(
        bytes: &[u8],
        joined: VerifiedDeviceList,
        current: Option<&Self>,
    ) -> Result<AcceptOutcome, RecordError> {
        let Some(current) = current else {
            return Ok(AcceptOutcome::Accepted(Self(joined)));
        };
        // Only a list the identity signed reaches this check (ADR 0014 section
        // 2.4: `CONFLICT`). The join itself lost which keys the list revived,
        // so the verified bytes are read once more.
        let received =
            DeviceSet::from_entries(&<DeviceList as RecordCodec>::decode(bytes)?.fields.devices)?
                .entries();
        if !revives_a_revoked_key(&received, current.devices()) {
            return Ok(AcceptOutcome::Accepted(Self(joined)));
        }
        let tombstones = new_tombstones(&current.devices().entries(), &received);
        if tombstones.is_empty() {
            return Ok(AcceptOutcome::Conflict);
        }
        current
            .with_learned(&tombstones)
            .map(AcceptOutcome::ConflictLearned)
    }

    /// Learns the tombstones of a `DeviceList` whose version is at or below
    /// `current`'s (module documentation, "Revocations that arrive below the
    /// floor"; ADR 0014 section 2.4). `current` is the join as the node read
    /// it inside the transaction that stores the result.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] if `current` or the list is not the
    /// account of `keys`; the decoding errors of a received list
    /// ([`RecordError::Encoding`], [`RecordError::InvalidKey`]);
    /// [`RecordError::InvalidSignature`] if the list has a new tombstone and
    /// a signature does not verify; [`RecordError::DeviceListFull`] never for
    /// a join that came from this module. In every error case nothing is
    /// learned.
    pub fn learn_from_stale(
        bytes: &[u8],
        keys: &AccountKeys,
        current: &Self,
    ) -> Result<StaleOutcome, RecordError> {
        Self::learn_with(bytes, keys, current, || Ok(()))
    }

    /// [`Self::learn_from_stale`] with `slot` asked only for a list with a new
    /// tombstone, right before its signatures: a replay or a list the node
    /// already learned from takes no permit.
    ///
    /// # Errors
    ///
    /// [`Gated::Busy`] when the gate is full, with no signature run and nothing
    /// learned; otherwise [`Gated::Refused`] with the error of
    /// [`Self::learn_from_stale`].
    pub fn learn_from_stale_gated(
        bytes: &[u8],
        keys: &AccountKeys,
        current: &Self,
        slot: &mut Slot<'_>,
    ) -> Result<StaleOutcome, Gated<RecordError>> {
        Self::learn_with(bytes, keys, current, || slot.before_signature())
    }

    /// The one body of [`Self::learn_from_stale`] and
    /// [`Self::learn_from_stale_gated`].
    fn learn_with<R: From<RecordError>>(
        bytes: &[u8],
        keys: &AccountKeys,
        current: &Self,
        before_signature: impl FnOnce() -> Result<(), R>,
    ) -> Result<StaleOutcome, R> {
        if current.account_id() != keys.account_id() {
            return Err(RecordError::WrongAccount.into());
        }
        let signed = <DeviceList as RecordCodec>::decode(bytes).map_err(RecordError::from)?;
        let received = DeviceSet::from_entries(&signed.fields.devices)?;
        if signed.fields.account_id != *keys.account_id().as_bytes() {
            return Err(RecordError::WrongAccount.into());
        }
        if signed.fields.version > current.version() {
            return Ok(StaleOutcome::NotStale);
        }
        let held = current.devices().entries();
        let tombstones = new_tombstones(&held, &received.entries());
        if tombstones.is_empty() {
            return Ok(StaleOutcome::NothingNew);
        }
        verify_decoded_with(&signed, keys, None, None, before_signature)?;
        Ok(current
            .with_learned(&tombstones)
            .map(StaleOutcome::Learned)?)
    }

    /// This join with `tombstones` (from `new_tombstones` over this join)
    /// applied, at the same version: the one place where a refused list's
    /// revocations enter the join, for stale lists and `CONFLICT` lists alike.
    fn with_learned(&self, tombstones: &[DeviceEntry]) -> Result<Self, RecordError> {
        let held = self.devices().entries();
        let devices = DeviceSet::from_entries(&with_tombstones(&held, tombstones)?)?;
        Ok(Self(VerifiedDeviceList::stored(
            *self.account_id(),
            self.version(),
            devices,
        )))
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
        state::encode(self.account_id(), self.version(), self.devices())
    }

    /// Reads stored state back for the account `account_id`, with every
    /// check of the module documentation.
    ///
    /// # Errors
    ///
    /// [`RecordError::InvalidJoinState`] for any length, format, count, order,
    /// key, device id, state or account problem; nothing is partially read.
    pub fn from_bytes(bytes: &[u8], account_id: &AccountId) -> Result<Self, RecordError> {
        Self::from_stored_for_account(bytes, account_id.as_bytes())
    }

    /// [`Self::from_bytes`] for a reader that holds the account's bytes as a
    /// fetch request named them, and no [`AccountKeys`]: the bytes are compared
    /// with the account in the stored state and no key is looked up, hashed or
    /// verified. A fetch must not wait for a signature
    /// gate, and the custodian lookup runs on the node's event loop. Every check
    /// of the module documentation applies, and bytes that name another account
    /// are refused, so the join's account is one the node verified when it
    /// stored the state. That is all that vouches for it: no hash proves this
    /// [`AccountId`], as the type's documentation says.
    ///
    /// # Errors
    ///
    /// [`RecordError::InvalidJoinState`] as for [`Self::from_bytes`].
    pub fn from_stored_for_account(
        bytes: &[u8],
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Self, RecordError> {
        let (version, devices) = state::decode(bytes, account_id)?;
        Ok(Self(VerifiedDeviceList::stored(
            AccountId::from_stored_bytes(*account_id),
            version,
            devices,
        )))
    }
}

/// Whether `received`, the entries of a verified `DeviceList`, lists as not
/// revoked a key that `known` holds as revoked.
fn revives_a_revoked_key(received: &[DeviceEntry], known: &DeviceSet) -> bool {
    let revoked: Vec<_> = known
        .revoked()
        .iter()
        .map(DeviceAuthPublicKey::serialize)
        .collect();
    received
        .iter()
        .any(|entry| entry.state == DeviceState::Listed && revoked.contains(&entry.auth_public_key))
}

pub(in crate::identity_records) mod stale;
pub mod stand_in;
mod state;

#[cfg(test)]
mod conflict_tests;
#[cfg(test)]
mod order_tests;
#[cfg(test)]
mod stale_tests;
#[cfg(test)]
mod tests;
