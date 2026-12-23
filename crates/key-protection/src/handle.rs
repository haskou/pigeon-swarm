// SPDX-License-Identifier: AGPL-3.0-only
//! The root key of a profile, kept behind a handle ([`RootKeyHandle`]), and the
//! operations that use it (ADR 0028 section 2.5.2, holders H1 and H2 of section
//! 2.5.5).
//!
//! Every operation opens or seals one family of records under the root key and
//! forwards to the function that owns the rule: the private prekeys, the
//! received write grants and the device state in `pigeon-store`, the hedged
//! bounded draw in `pigeon-crypto`; the own mailboxes and the stored seed are in
//! the child modules. No operation returns or lends the key, and none takes a
//! closure over it, so the owner of a handle holds the operations and never the
//! key.
//!
//! The handle has no `Debug`, `Display`, `Serialize`, `Clone`, `Copy` or
//! `Default`, no trait that lends its field and no public constructor; only the
//! unlock, the creation and the draft of this crate make one. The key zeroizes
//! when the handle drops.

use std::num::NonZeroU64;

use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    error::CryptoError,
    local_protection::RootKey,
    prekeys::{PrivatePrekeys, StaticPrekeyIds},
    random::uniform::{UniformUse, uniform_below},
    registration_id::RegistrationId,
    write_grant::ReceivedWriteGrant,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    database::{Database, Transaction},
    device_state::DeviceState,
    error::StoreError,
    private_prekeys::{self, HeldPrekeys},
    received_grants::{self, GrantOutcome, ReceivedGrant, SameNode, SenderDeviceAddress},
};
use zeroize::ZeroizeOnDrop;

pub mod mailbox;
pub mod seed;

/// The root key of a profile, owned: the operations of ADR 0028 section 2.5.2
/// and no accessor.
pub struct RootKeyHandle {
    root_key: RootKey,
}

/// The key zeroizes when the handle drops: the one field is the zeroizing
/// [`RootKey`] (`root_key_tests`).
impl ZeroizeOnDrop for RootKeyHandle {}

impl RootKeyHandle {
    /// The handle of `root_key`, proved by the unlock or the creation that made
    /// it.
    pub(crate) const fn new(root_key: RootKey) -> Self {
        Self { root_key }
    }

    /// The private prekeys, opened; `None` when the profile holds none.
    ///
    /// # Errors
    /// As `pigeon_store::private_prekeys::load`.
    pub fn private_prekeys(
        &self,
        database: &Database,
        registration_id: RegistrationId,
        device_id: DeviceId,
    ) -> Result<Option<PrivatePrekeys>, StoreError> {
        private_prekeys::load(database, &self.root_key, registration_id, device_id)
    }

    /// The private prekeys with the sealed bytes they were read from.
    ///
    /// # Errors
    /// As `pigeon_store::private_prekeys::load_with_seal`.
    pub fn sealed_prekeys(
        &self,
        database: &Database,
        registration_id: RegistrationId,
        device_id: DeviceId,
    ) -> Result<Option<HeldPrekeys>, StoreError> {
        private_prekeys::load_with_seal(database, &self.root_key, registration_id, device_id)
    }

    /// Seals `prekeys` and keeps them as the first set, inside `transaction`.
    ///
    /// # Errors
    /// As `pigeon_store::private_prekeys::keep_in`.
    pub fn keep_prekeys_in(
        &self,
        transaction: &Transaction<'_>,
        prekeys: &PrivatePrekeys,
    ) -> Result<(), StoreError> {
        private_prekeys::keep_in(transaction, &self.root_key, prekeys)
    }

    /// Keeps `prekeys` as the first set, before the public halves are sent.
    ///
    /// # Errors
    /// As `pigeon_store::private_prekeys::keep`.
    #[cfg(feature = "test-support")]
    pub fn keep_prekeys_for_tests(
        &self,
        database: &Database,
        prekeys: &PrivatePrekeys,
    ) -> Result<(), StoreError> {
        private_prekeys::keep(database, &self.root_key, prekeys)
    }

    /// Replaces the sealed set `expected_sealed` with `new_set`, as its own
    /// transaction.
    ///
    /// # Errors
    /// As `pigeon_store::private_prekeys::replace`.
    pub fn replace_prekeys(
        &self,
        database: &Database,
        registration_id: RegistrationId,
        device_id: DeviceId,
        expected_sealed: &[u8],
        new_set: &PrivatePrekeys,
    ) -> Result<(), StoreError> {
        private_prekeys::replace(
            database,
            &self.root_key,
            registration_id,
            device_id,
            expected_sealed,
            new_set,
        )
    }

    /// Replaces the sealed set `expected_sealed` with `new_set`, inside
    /// `transaction`.
    ///
    /// # Errors
    /// As `pigeon_store::private_prekeys::replace_in`.
    pub fn replace_prekeys_in(
        &self,
        transaction: &Transaction<'_>,
        registration_id: RegistrationId,
        device_id: DeviceId,
        expected_sealed: &[u8],
        new_set: &PrivatePrekeys,
    ) -> Result<(), StoreError> {
        private_prekeys::replace_in(
            transaction,
            &self.root_key,
            registration_id,
            device_id,
            expected_sealed,
            new_set,
        )
    }

    /// Wipes the retired static pair when its grace is over; returns the ids
    /// wiped.
    ///
    /// # Errors
    /// As `pigeon_store::private_prekeys::drop_retired`.
    pub fn drop_retired_prekeys(
        &self,
        database: &Database,
        registration_id: RegistrationId,
        device_id: DeviceId,
        clock: &dyn Clock,
    ) -> Result<Option<StaticPrekeyIds>, StoreError> {
        private_prekeys::drop_retired(database, &self.root_key, registration_id, device_id, clock)
    }

    /// The write grant held for `sender` in `network`, with its key opened.
    ///
    /// # Errors
    /// As `pigeon_store::received_grants::load`.
    pub fn received_grant(
        &self,
        database: &Database,
        sender: &SenderDeviceAddress,
        network: &NetworkId,
    ) -> Result<Option<ReceivedGrant>, StoreError> {
        received_grants::load(database, &self.root_key, sender, network)
    }

    /// Stores a write grant received from `sender`, as its own transaction.
    ///
    /// # Errors
    /// As `pigeon_store::received_grants::store`.
    pub fn store_received_grant(
        &self,
        database: &Database,
        sender: &SenderDeviceAddress,
        grant: &ReceivedWriteGrant,
        same_node: SameNode<'_>,
    ) -> Result<GrantOutcome, StoreError> {
        received_grants::store(database, &self.root_key, sender, grant, same_node)
    }

    /// Stores a write grant received from `sender`, inside `transaction`.
    ///
    /// # Errors
    /// As `pigeon_store::received_grants::store_in`.
    pub fn store_received_grant_in(
        &self,
        transaction: &Transaction<'_>,
        sender: &SenderDeviceAddress,
        grant: &ReceivedWriteGrant,
        same_node: SameNode<'_>,
    ) -> Result<GrantOutcome, StoreError> {
        received_grants::store_in(transaction, &self.root_key, sender, grant, same_node)
    }

    /// A value below `bound`, drawn with the hedge key of the profile for
    /// `purpose`.
    ///
    /// # Errors
    /// As `pigeon_crypto::random::uniform::uniform_below`.
    pub fn uniform_below(
        &self,
        purpose: UniformUse,
        bound: NonZeroU64,
        clock: &dyn Clock,
    ) -> Result<u64, CryptoError> {
        uniform_below(purpose, bound, &self.root_key, clock)
    }

    /// The device state of the profile, or a new one when the device has none;
    /// the load proves that the root key opens it.
    ///
    /// # Errors
    /// As `pigeon_store::device_state::DeviceState::load_or_create`.
    pub fn load_or_create_device_state(
        &self,
        database: &Database,
    ) -> Result<DeviceState, StoreError> {
        DeviceState::load_or_create(database, &self.root_key)
    }

    /// Stores the state of a device that was made elsewhere (a draft): its
    /// authentication key and registration id, sealed under this key.
    ///
    /// # Errors
    /// As `pigeon_store::device_state::DeviceState::store_new`.
    pub fn store_new_device_state(
        &self,
        database: &Database,
        device_key: &DeviceAuthKey,
        registration_id: RegistrationId,
    ) -> Result<DeviceState, StoreError> {
        DeviceState::store_new(database, &self.root_key, device_key, registration_id)
    }

    /// A database key of its own, wrapped under this key, for a scratch
    /// database of a test.
    ///
    /// # Errors
    /// As `pigeon_crypto::local_protection::database_key::create_database_key`.
    #[cfg(feature = "test-support")]
    pub fn scratch_database_key_for_tests(
        &self,
    ) -> Result<
        (
            pigeon_crypto::local_protection::database_key::DatabaseKey,
            pigeon_crypto::local_protection::database_key::WrappedDatabaseKey,
        ),
        pigeon_crypto::error::LocalProtectionError,
    > {
        pigeon_crypto::local_protection::database_key::create_database_key(&self.root_key)
    }
}

#[cfg(test)]
mod root_key_tests;
