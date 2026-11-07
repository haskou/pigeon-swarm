// SPDX-License-Identifier: AGPL-3.0-only
//! The ports of the `DeviceList` store and the answers it gives.

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::device_join::DeviceListJoin;
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_crypto::signature_gate::Slot;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::Connection;

use crate::records::RecordStoreError;

/// What the node answers to a published `DeviceList` (ADR 0014 section 2.2).
/// Each variant is one wire answer; `current` and the version are the numbers
/// the wire carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "every outcome is an answer to the publisher"]
pub enum PublishOutcome {
    /// The list is stored: the version now served (`PublishRecordResponse`).
    Accepted {
        /// The version now stored.
        version: u64,
    },
    /// The list is byte-identical to the stored one: answered as applied,
    /// nothing changed (ADR 0014 section 2.9, the device's own retry).
    Identical {
        /// The version stored.
        version: u64,
    },
    /// `STALE` with `current`: the version is at or below the floor. Its
    /// tombstones may have been learned (section 2.4, PS-318), which the
    /// answer does not say.
    Stale {
        /// The floor, the version the node holds.
        current: u64,
    },
    /// `CONFLICT`, with no `current` (section 2.2): the list would bring back
    /// a revoked key. Its tombstones may have been learned (PS-343).
    Conflict,
    /// The list is in a signing-domain format below the account's ratchet
    /// (ADR 0012 AG6). It teaches nothing. The wire code is decided with the
    /// format ratchet card (PS-261), which is the only way to produce this.
    FormatRefused,
    /// `INVALID`: size, structure, key form, account or signature failed. It
    /// teaches nothing.
    Invalid(RecordError),
    /// `UNKNOWN_ACCOUNT`: the account has no stored `IdentityDoc`.
    UnknownAccount,
}

/// Port: the verified keys of an account, from its stored `IdentityDoc`
/// (written by the `IdentityDoc` store, PS-352).
///
/// The keys of an account never change once its first document is stored (the
/// identity key hashes to the account, the ML-DSA key is pinned, ADR 0014
/// section 2.4), so the store asks **before** it opens its transaction. An
/// implementor that shares the database must not wait for the store's lock.
/// The answer can still be out of date by the time the store has its lock (the
/// account removed, or created again with another ML-DSA key), so the store
/// compares the keys it used with the stored document inside its transaction.
///
/// **Only a publish asks for the keys** (PS-397, holder note H5): a lookup that
/// finds no keys in memory verifies the stored document, which is a signature
/// check, so it takes the permit of the request's `slot` and is dropped when the
/// gate is full. A fetch, the join of an account and the custodian lookup never
/// ask for keys: they must not wait for a permit.
pub trait AccountKeyLookup: Send + Sync {
    /// The keys of `account_id`, or `None` if no `IdentityDoc` is stored. A
    /// lookup that hits the in-memory keys touches `slot` not at all; one that
    /// has to verify the stored document does it through `slot`, whatever the
    /// answer turns out to be.
    ///
    /// # Errors
    /// [`RecordStoreError`] when the lookup fails; it must not carry a secret.
    /// [`RecordStoreError::VerificationsBusy`] when the stored document had to be
    /// verified and the gate was full.
    fn account_keys(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        slot: &mut Slot<'_>,
    ) -> Result<Option<AccountKeys>, RecordStoreError>;
}

/// The open transaction of a `DeviceList` write, lent to [`DevicePurge`]. A
/// purge that deletes through it commits or rolls back together with the join
/// that revoked the key; one that used another connection could not.
#[derive(Debug)]
pub struct PurgeScope<'transaction> {
    connection: &'transaction Connection,
}

impl<'transaction> PurgeScope<'transaction> {
    /// A scope over the caller's open transaction. The caller (the `DeviceList`
    /// store, or a test that models its transaction) owns the transaction.
    pub(in crate::records) const fn new(connection: &'transaction Connection) -> Self {
        Self { connection }
    }

    /// The connection of the open transaction. Do not commit, roll back or
    /// begin a transaction on it.
    #[must_use]
    pub const fn connection(&self) -> &Connection {
        self.connection
    }
}

/// Port: remove what a revoked key left behind (ADR 0014 section 2.6: "the
/// node deletes the bundle and the pool of a key as soon as an accepted
/// `DeviceList` makes that key no longer the active holder of its id"). The
/// bundle and prekey store (PS-351) implements it.
pub trait DevicePurge: Send + Sync {
    /// Deletes the device bundle and the one-time prekey pool of `device_id`
    /// of `account_id` that `key` wrote, through `scope`. Called once per key
    /// that stopped being the active holder, inside the transaction that stores
    /// the join, in ascending device-id order. Deleting nothing (no bundle
    /// was ever written, another key's bundle sits under the id) is success.
    ///
    /// # Errors
    /// [`RecordStoreError`] when a delete fails; the whole write, the join
    /// included, is then rolled back.
    fn purge(
        &self,
        scope: &PurgeScope<'_>,
        account_id: &AccountId,
        device_id: DeviceId,
        key: &DeviceAuthPublicKey,
    ) -> Result<(), RecordStoreError>;

    /// Called once per key that stopped being the active holder, **after** the
    /// transaction that stored the join has committed, in the same order as
    /// [`DevicePurge::purge`]. It is for state that lives outside the lent
    /// transaction and that a write racing the commit may have added after
    /// `purge` ran: the node's intro queue, whose `PutIntro` checks the join
    /// before the commit and stores after it (PS-515, SL-PS499 finding 5).
    ///
    /// It cannot fail the write, which is already durable; an implementor logs
    /// what it could not remove, without any key or identifier. The default
    /// does nothing.
    fn purged(&self, _account_id: &AccountId, _device_id: DeviceId, _key: &DeviceAuthPublicKey) {}
}

/// Port: the `DeviceList` of each account and the node's view of its devices.
pub trait DeviceListStore: Send + Sync {
    /// Applies ADR 0014 sections 2.4, 2.5 and 2.9 to a received `DeviceList`
    /// (`PublishRecord` with `RECORD_KIND_DEVICE_LIST`).
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database, the key lookup or the purge
    /// fails, or when the account's stored state is corrupt (its writes are
    /// refused). Nothing was changed in that case.
    fn publish(&self, record: &[u8]) -> Result<PublishOutcome, RecordStoreError>;

    /// The stored bytes of the highest accepted list, unchanged
    /// (`FetchRecord`). Does not depend on the join.
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database fails.
    fn fetch(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<Vec<u8>>, RecordStoreError>;

    /// The node's join for the account, or `None` before its first list or
    /// without an `IdentityDoc` (removing an account deletes its list row in the
    /// same transaction). Verifies no signature and takes no permit: the stored
    /// state is read back for the account the caller names, never through its
    /// keys, so the join, the active holder and the custodian lookup never wait
    /// for the verification gate (PS-397, holder note H5).
    ///
    /// # Errors
    /// [`RecordStoreError::CorruptJoin`] if the stored join is not valid: a
    /// writer must not be authorized from state that cannot be trusted.
    fn join(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<DeviceListJoin>, RecordStoreError>;

    /// The active holder of `device_id`, the only key that may write that id's
    /// bundle and one-time prekeys (`DEVICE_NOT_ACTIVE` when `None`).
    ///
    /// # Errors
    /// As [`DeviceListStore::join`].
    fn active_device(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: DeviceId,
    ) -> Result<Option<RemoteDevice>, RecordStoreError> {
        Ok(self
            .join(account_id)?
            .and_then(|join| join.active_device(device_id)))
    }
}
