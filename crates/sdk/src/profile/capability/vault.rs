// SPDX-License-Identifier: AGPL-3.0-only
//! The root key of the profile, and the only operations that use it (ADR 0028
//! section 2.5.2, holders H1 and H2 of section 2.5.5).
//!
//! Every method opens or seals one family of records under the root key and
//! forwards to the function that owns the rule: the private prekeys and the
//! received write grants in `pigeon-store`, the own mailboxes in
//! `crate::mailbox_vault`, the sealed seed in `profile::stored_seed`, the
//! hedged bounded draw in `pigeon-crypto`. No method of any visibility returns
//! or lends the key, and none takes a closure over it, so a domain module of
//! the profile holds the operations and never the key.
//!
//! `Vault` has no `Debug`, `Display`, `Serialize`, `Clone`, `Copy` or
//! `Default`; the key zeroizes when the handle drops.

use std::num::NonZeroU64;

use pigeon_core::rotation::rounds::DueRound;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    error::CryptoError,
    prekeys::{PrivatePrekeys, StaticPrekeyIds},
    random::uniform::{UniformUse, uniform_below},
    registration_id::RegistrationId,
    seed::Seed,
    write_grant::ReceivedWriteGrant,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    database::{Database, Transaction},
    error::StoreError,
    own_mailboxes::OwnMailbox,
    private_prekeys::{self, HeldPrekeys},
    received_grants::{self, GrantOutcome, ReceivedGrant, SenderDeviceAddress},
};
#[cfg(test)]
use {
    pigeon_crypto::{
        error::LocalProtectionError,
        local_protection::database_key::{DatabaseKey, WrappedDatabaseKey, create_database_key},
        mailbox_key::MailboxKey,
        mailbox_write_key::MailboxWriteKey,
    },
    pigeon_proto::mailbox_id::MailboxId,
    pigeon_store::own_mailboxes,
};

use crate::{
    grant_node::require_canonical,
    mailbox_vault,
    profile::{ProfileError, stored_seed::open_stored},
};

/// The root key of a profile, owned: the operations of 2.5.2 and no accessor.
pub(in crate::profile) struct Vault {
    root_key: RootKey,
}

impl Vault {
    /// The vault of `root_key`, proved by the open chain before this call.
    pub(in crate::profile) const fn new(root_key: RootKey) -> Self {
        Self { root_key }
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
        private_prekeys::load(database, &self.root_key, registration_id, device_id)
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
        private_prekeys::load_with_seal(database, &self.root_key, registration_id, device_id)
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
        private_prekeys::keep_in(transaction, &self.root_key, prekeys)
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
    pub(in crate::profile) fn replace_prekeys_in(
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
    pub(in crate::profile) fn drop_retired_prekeys(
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
        let held = received_grants::load(database, &self.root_key, sender, network)?;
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
        received_grants::store(database, &self.root_key, sender, grant)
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
        received_grants::store_in(transaction, &self.root_key, sender, grant)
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
        mailbox_vault::load_mailbox(database, &self.root_key, network)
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
        mailbox_vault::create_mailbox(database, &self.root_key, network, clock)
    }

    /// Rotates the write key of `mailbox`.
    ///
    /// # Errors
    /// As `crate::mailbox_vault::rotate_mailbox`.
    pub(in crate::profile) fn rotate_mailbox(
        &self,
        database: &Database,
        mailbox: &OwnMailbox,
        clock: &dyn Clock,
    ) -> Result<OwnMailbox, StoreError> {
        mailbox_vault::rotate_mailbox(database, &self.root_key, mailbox, clock)
    }

    /// Rotates the write key of `mailbox` for `round` and links the round to
    /// the new version in the same transaction.
    ///
    /// # Errors
    /// As `crate::mailbox_vault::rotate_mailbox_for_round`.
    pub(in crate::profile) fn rotate_mailbox_for_round(
        &self,
        database: &Database,
        mailbox: &OwnMailbox,
        round: &DueRound,
        clock: &dyn Clock,
    ) -> Result<OwnMailbox, StoreError> {
        mailbox_vault::rotate_mailbox_for_round(database, &self.root_key, mailbox, round, clock)
    }

    /// The seed the profile keeps, opened with its root key and checked against
    /// its account binding: a new zeroizing copy at every call.
    ///
    /// # Errors
    /// As `crate::profile::stored_seed::open_stored`.
    pub(in crate::profile) fn stored_seed(
        &self,
        database: &Database,
    ) -> Result<Seed, ProfileError> {
        open_stored(database, &self.root_key)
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
        uniform_below(purpose, bound, &self.root_key, clock)
    }

    /// A database key of its own, for a scratch database of a test.
    ///
    /// # Errors
    /// As `pigeon_crypto::local_protection::database_key::create_database_key`.
    #[cfg(test)]
    pub(in crate::profile) fn scratch_database_key(
        &self,
    ) -> Result<(DatabaseKey, WrappedDatabaseKey), LocalProtectionError> {
        create_database_key(&self.root_key)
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
        private_prekeys::keep(database, &self.root_key, prekeys)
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
        own_mailboxes::create(
            database,
            &self.root_key,
            network,
            mailbox_key,
            write_key,
            registration_version,
        )
    }
}

#[cfg(test)]
mod tests;
