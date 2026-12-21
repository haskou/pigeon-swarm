// SPDX-License-Identifier: AGPL-3.0-only
//! The profile as the keeper of the mailbox keys of its device (ADR 0021
//! sections 2.1 and 2.2): [`MailboxVault`] over its database and its
//! [`Vault`](super::capability::Vault).

use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_store::{admission_tokens::HeldAdmission, error::StoreError, own_mailboxes::OwnMailbox};

use super::Profile;
use crate::{
    error::SdkError,
    identifiers::NetworkId,
    mailbox_vault::{self, MailboxVault, SendPermit},
};

impl MailboxVault for Profile {
    fn refuse_when_removed(&self) -> Result<SendPermit<'_>, SdkError> {
        self.refuse_sending_when_removed()
    }

    fn load(&self, network: &NetworkId) -> Result<Option<OwnMailbox>, StoreError> {
        self.vault.mailbox(&self.database, network.as_proto())
    }

    fn create(&self, network: &NetworkId, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        self.vault
            .create_mailbox(&self.database, network.as_proto(), clock)
    }

    fn rotate(&self, mailbox: &OwnMailbox, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        self.vault.rotate_mailbox(&self.database, mailbox, clock)
    }

    fn registered_version(
        &self,
        mailbox: &OwnMailbox,
        node_address: &str,
    ) -> Result<Option<u64>, StoreError> {
        mailbox_vault::registered_version(&self.database, mailbox, node_address)
    }

    fn mark_registered(&self, mailbox: &OwnMailbox, node_address: &str) -> Result<(), StoreError> {
        mailbox_vault::mark_registered(&self.database, mailbox, node_address)
    }

    fn held_admission(
        &self,
        mailbox: &OwnMailbox,
        issuer: &[u8],
        clock: &dyn Clock,
    ) -> Result<Option<HeldAdmission>, SdkError> {
        self.held_unexpired_admission(mailbox.network(), issuer, clock)
    }

    fn discard_admission(&self, mailbox: &OwnMailbox, issuer: &[u8]) -> Result<(), SdkError> {
        self.discard_admission_of(mailbox.network(), issuer)
    }

    fn admission_in_flight(&self) -> Option<Arc<tokio::sync::Mutex<()>>> {
        Some(Arc::clone(&self.admission_in_flight))
    }
}

/// The mailboxes of a profile and a send permit, for the integration tests;
/// with `test-support`, which a product never enables (ADR 0004 section 9).
impl Profile {
    /// [`MailboxVault::load`], for tests only.
    ///
    /// # Errors
    /// As [`MailboxVault::load`].
    #[cfg(feature = "test-support")]
    pub fn mailbox_for_test(&self, network: &NetworkId) -> Result<Option<OwnMailbox>, StoreError> {
        MailboxVault::load(self, network)
    }

    /// [`MailboxVault::create`], for tests only.
    ///
    /// # Errors
    /// As [`MailboxVault::create`].
    #[cfg(feature = "test-support")]
    pub fn create_mailbox_for_test(
        &self,
        network: &NetworkId,
        clock: &dyn Clock,
    ) -> Result<OwnMailbox, StoreError> {
        MailboxVault::create(self, network, clock)
    }

    /// [`MailboxVault::rotate`], for tests only.
    ///
    /// # Errors
    /// As [`MailboxVault::rotate`].
    #[cfg(feature = "test-support")]
    pub fn rotate_mailbox_for_test(
        &self,
        mailbox: &OwnMailbox,
        clock: &dyn Clock,
    ) -> Result<OwnMailbox, StoreError> {
        MailboxVault::rotate(self, mailbox, clock)
    }

    /// [`MailboxVault::registered_version`], for tests only.
    ///
    /// # Errors
    /// As [`MailboxVault::registered_version`].
    #[cfg(feature = "test-support")]
    pub fn registered_version_for_test(
        &self,
        mailbox: &OwnMailbox,
        node_address: &str,
    ) -> Result<Option<u64>, StoreError> {
        MailboxVault::registered_version(self, mailbox, node_address)
    }

    /// [`MailboxVault::mark_registered`], and this run reads the mailbox at `node_address`
    /// (what the open of an inbox leaves), for tests only.
    ///
    /// # Errors
    /// As [`MailboxVault::mark_registered`].
    #[cfg(feature = "test-support")]
    pub fn mark_registered_for_test(
        &self,
        mailbox: &OwnMailbox,
        node_address: &str,
    ) -> Result<(), StoreError> {
        MailboxVault::mark_registered(self, mailbox, node_address)?;
        self.note_reading_node(mailbox.network(), node_address);
        Ok(())
    }

    /// The permit of one send, after the one refusal of the removed state, for
    /// tests that drive a node adapter.
    ///
    /// # Errors
    /// As `Profile::refuse_sending_when_removed`.
    #[cfg(feature = "test-support")]
    pub fn send_permit_for_test(&self) -> Result<SendPermit<'_>, SdkError> {
        self.refuse_sending_when_removed()
    }
}

#[cfg(test)]
mod tests;
