// SPDX-License-Identifier: AGPL-3.0-only
//! The root key handle of the profile, and the only operations that use it (ADR
//! 0028 section 2.5.2, holders H1 and H2 of section 2.5.5).
//!
//! Every method forwards to one operation of the handle
//! (`pigeon_key_protection::handle::RootKeyHandle`), which opens or seals one
//! family of records under the root key: the private prekeys and the received
//! write grants, the own mailboxes, the sealed seed, the hedged bounded draw. No
//! method of any visibility returns or lends the key, and none takes a closure
//! over it, so a domain module of the profile holds the operations and never
//! the key.
//!
//! `Vault` has no `Debug`, `Display`, `Serialize`, `Clone`, `Copy` or
//! `Default`; the key zeroizes when the handle drops.

use std::num::NonZeroU64;

use pigeon_core::account::Account;
use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    error::CryptoError,
    prekeys::{PrivatePrekeys, StaticPrekeyIds},
    random::uniform::UniformUse,
    registration_id::RegistrationId,
    write_grant::ReceivedWriteGrant,
};
use pigeon_key_protection::handle::RootKeyHandle;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    database::{Database, Transaction},
    error::StoreError,
    own_mailboxes::OwnMailbox,
    private_prekeys::HeldPrekeys,
    received_grants::{GrantOutcome, ReceivedGrant, SenderDeviceAddress},
};
#[cfg(test)]
use {
    pigeon_crypto::{
        error::LocalProtectionError,
        local_protection::database_key::{DatabaseKey, WrappedDatabaseKey},
        mailbox_key::MailboxKey,
        mailbox_write_key::MailboxWriteKey,
    },
    pigeon_proto::mailbox_id::MailboxId,
};

use crate::{
    grant_node::require_canonical,
    mailbox_vault::{self, same_node},
    profile::ProfileError,
};

/// The root key handle of a profile, owned: the operations of 2.5.2 and no
/// accessor.
pub(in crate::profile) struct Vault {
    key: RootKeyHandle,
}

impl Vault {
    /// The vault of `key`, proved by the open chain before this call.
    pub(in crate::profile) const fn new(key: RootKeyHandle) -> Self {
        Self { key }
    }

    /// The private prekeys, opened; `None` when the profile holds none.
    ///
    /// # Errors
    /// As `pigeon_store::private_prekeys::load`.
    pub(in crate::profile) fn private_prekeys(
        &self,
        database: &Database,
        registration_id: RegistrationId,
        device_id: DeviceId,
    ) -> Result<Option<PrivatePrekeys>, StoreError> {
        self.key
            .private_prekeys(database, registration_id, device_id)
    }

    /// The private prekeys with the sealed bytes they were read from.
    ///
    /// # Errors
    /// As `pigeon_store::private_prekeys::load_with_seal`.
    pub(in crate::profile) fn sealed_prekeys(
        &self,
        database: &Database,
        registration_id: RegistrationId,
        device_id: DeviceId,
    ) -> Result<Option<HeldPrekeys>, StoreError> {
        self.key
            .sealed_prekeys(database, registration_id, device_id)
    }

    /// Seals `prekeys` and keeps them as the first set, inside `transaction`.
    ///
    /// # Errors
    /// As `pigeon_store::private_prekeys::keep_in`.
    pub(in crate::profile) fn keep_prekeys_in(
        &self,
        transaction: &Transaction<'_>,
        prekeys: &PrivatePrekeys,
    ) -> Result<(), StoreError> {
        self.key.keep_prekeys_in(transaction, prekeys)
    }

    /// Replaces the sealed set `expected_sealed` with `new_set`, as its own
    /// transaction.
    ///
    /// # Errors
    /// As `pigeon_store::private_prekeys::replace`.
    pub(in crate::profile) fn replace_prekeys(
        &self,
        database: &Database,
        registration_id: RegistrationId,
        device_id: DeviceId,
        expected_sealed: &[u8],
        new_set: &PrivatePrekeys,
    ) -> Result<(), StoreError> {
        self.key.replace_prekeys(
            database,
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
    pub(in crate::profile) fn replace_prekeys_in(
        &self,
        transaction: &Transaction<'_>,
        registration_id: RegistrationId,
        device_id: DeviceId,
        expected_sealed: &[u8],
        new_set: &PrivatePrekeys,
    ) -> Result<(), StoreError> {
        self.key.replace_prekeys_in(
            transaction,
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
    pub(in crate::profile) fn drop_retired_prekeys(
        &self,
        database: &Database,
        registration_id: RegistrationId,
        device_id: DeviceId,
        clock: &dyn Clock,
    ) -> Result<Option<StaticPrekeyIds>, StoreError> {
        self.key
            .drop_retired_prekeys(database, registration_id, device_id, clock)
    }

    /// The write grant held for `sender` in `network`, with its key opened.
    ///
    /// # Errors
    /// As `pigeon_store::received_grants::load`, and
    /// [`MailboxError::ReceivedGrantMalformed`](pigeon_store::error::MailboxError)
    /// for a held grant whose node is not canonical (it is checked before every
    /// `Put`, never trusted from the record).
    pub(in crate::profile) fn received_grant(
        &self,
        database: &Database,
        sender: &SenderDeviceAddress,
        network: &NetworkId,
    ) -> Result<Option<ReceivedGrant>, StoreError> {
        let held = self.key.received_grant(database, sender, network)?;
        if let Some(grant) = &held {
            require_canonical(grant.node())?;
        }
        Ok(held)
    }

    /// Stores a write grant received from `sender`, as its own transaction.
    ///
    /// # Errors
    /// As `pigeon_store::received_grants::store`, after the canonical check of the
    /// node of the grant (`grant_node::require_canonical`).
    pub(in crate::profile) fn store_received_grant(
        &self,
        database: &Database,
        sender: &SenderDeviceAddress,
        grant: &ReceivedWriteGrant,
    ) -> Result<GrantOutcome, StoreError> {
        require_canonical(grant.node())?;
        self.key
            .store_received_grant(database, sender, grant, &same_node)
    }

    /// Stores a write grant received from `sender`, inside `transaction`.
    ///
    /// # Errors
    /// As `pigeon_store::received_grants::store_in`, after the canonical check of
    /// the node of the grant (`grant_node::require_canonical`).
    pub(in crate::profile) fn store_received_grant_in(
        &self,
        transaction: &Transaction<'_>,
        sender: &SenderDeviceAddress,
        grant: &ReceivedWriteGrant,
    ) -> Result<GrantOutcome, StoreError> {
        require_canonical(grant.node())?;
        self.key
            .store_received_grant_in(transaction, sender, grant, &same_node)
    }

    /// The own mailbox of `network`, opened; `None` when there is none.
    ///
    /// # Errors
    /// As `crate::mailbox_vault::load_mailbox`.
    pub(in crate::profile) fn mailbox(
        &self,
        database: &Database,
        network: &NetworkId,
    ) -> Result<Option<OwnMailbox>, StoreError> {
        mailbox_vault::load_mailbox(database, &self.key, network)
    }

    /// Makes the own mailbox of `network` with fresh keys.
    ///
    /// # Errors
    /// As `crate::mailbox_vault::create_mailbox`.
    pub(in crate::profile) fn create_mailbox(
        &self,
        database: &Database,
        network: &NetworkId,
        clock: &dyn Clock,
    ) -> Result<OwnMailbox, StoreError> {
        mailbox_vault::create_mailbox(database, &self.key, network, clock)
    }

    /// Rotates the write key of `mailbox`, with the writes of `also`, which is
    /// given the new version, in the same transaction. Only
    /// `Profile::rotate_and_arm` calls it.
    ///
    /// # Errors
    /// As `crate::mailbox_vault::rotate_mailbox`.
    pub(in crate::profile) fn rotate_mailbox(
        &self,
        database: &Database,
        mailbox: &OwnMailbox,
        clock: &dyn Clock,
        also: impl FnOnce(&Transaction<'_>, u64) -> Result<(), StoreError>,
    ) -> Result<OwnMailbox, StoreError> {
        mailbox_vault::rotate_mailbox(database, &self.key, mailbox, clock, also)
    }

    /// Takes the resting mailbox of `network` back into use with a new write key, with the writes
    /// of `also` in the same transaction. Only `Profile::use_network_again` calls it.
    ///
    /// # Errors
    /// As `pigeon_key_protection::handle::RootKeyHandle::wake_mailbox_with`.
    pub(in crate::profile) fn wake_mailbox<E: From<StoreError>>(
        &self,
        database: &Database,
        network: &NetworkId,
        clock: &dyn Clock,
        also: impl FnOnce(&Transaction<'_>) -> Result<(), E>,
    ) -> Result<Option<u64>, E> {
        self.key.wake_mailbox_with(database, network, clock, also)
    }

    /// The account of the device `device_id` over the seed the profile keeps,
    /// opened with its root key and checked against its account binding: the
    /// seed moves into a new account, so the vault lends no seed.
    ///
    /// # Errors
    /// As `pigeon_key_protection::handle::RootKeyHandle::stored_account`.
    pub(in crate::profile) fn stored_account(
        &self,
        database: &Database,
        device_id: DeviceId,
        registration_id: RegistrationId,
    ) -> Result<Account, ProfileError> {
        Ok(self
            .key
            .stored_account(database, device_id, registration_id)?)
    }

    /// A value below `bound`, drawn with the hedge key of the profile for
    /// `purpose`.
    ///
    /// # Errors
    /// As `pigeon_crypto::random::uniform::uniform_below`.
    pub(in crate::profile) fn uniform_below(
        &self,
        purpose: UniformUse,
        bound: NonZeroU64,
        clock: &dyn Clock,
    ) -> Result<u64, CryptoError> {
        self.key.uniform_below(purpose, bound, clock)
    }

    /// A database key of its own, for a scratch database of a test.
    ///
    /// # Errors
    /// As `pigeon_crypto::local_protection::database_key::create_database_key`.
    #[cfg(test)]
    pub(in crate::profile) fn scratch_database_key(
        &self,
    ) -> Result<(DatabaseKey, WrappedDatabaseKey), LocalProtectionError> {
        self.key.scratch_database_key_for_tests()
    }

    /// Keeps `prekeys` as the first set, before the public halves are sent.
    ///
    /// # Errors
    /// As `pigeon_store::private_prekeys::keep`.
    #[cfg(test)]
    pub(in crate::profile) fn keep_prekeys(
        &self,
        database: &Database,
        prekeys: &PrivatePrekeys,
    ) -> Result<(), StoreError> {
        self.key.keep_prekeys_for_tests(database, prekeys)
    }

    /// Stores an own mailbox of `network` with the given keys, as the
    /// registration of a network leaves it.
    ///
    /// # Errors
    /// As `pigeon_store::own_mailboxes::create`.
    #[cfg(test)]
    pub(in crate::profile) fn create_mailbox_with_keys(
        &self,
        database: &Database,
        network: &NetworkId,
        mailbox_key: &MailboxKey,
        write_key: &MailboxWriteKey,
        registration_version: u64,
    ) -> Result<MailboxId, StoreError> {
        self.key.create_mailbox_with_keys(
            database,
            network,
            mailbox_key,
            write_key,
            registration_version,
        )
    }
}

#[cfg(test)]
mod tests;
