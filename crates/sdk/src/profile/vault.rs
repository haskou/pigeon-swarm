// SPDX-License-Identifier: AGPL-3.0-only
//! The profile as the keeper of the mailbox keys of its device (ADR 0021
//! sections 2.1 and 2.2): [`MailboxVault`] over its database and its
//! [`Vault`](super::capability::Vault).

use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_store::{
    admission_tokens::HeldAdmission,
    database::Transaction,
    error::StoreError,
    own_mailboxes::{self, AcceptedVersion, OwnMailbox},
};

use super::Profile;
use crate::{
    error::SdkError,
    identifiers::NetworkId,
    mailbox_vault::{self, MailboxVault, ProvenNode, SendPermit},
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
        self.rotate_and_arm(mailbox, clock, |_, _| Ok(()))
    }

    fn registered_version(
        &self,
        mailbox: &OwnMailbox,
        node_peer_id: &[u8],
    ) -> Result<Option<AcceptedVersion>, StoreError> {
        mailbox_vault::registered_version(&self.database, mailbox, node_peer_id)
    }

    fn mark_registered(&self, mailbox: &OwnMailbox, node: &ProvenNode) -> Result<(), StoreError> {
        mailbox_vault::mark_registered(&self.database, mailbox, node)
    }

    fn move_registered(&self, mailbox: &OwnMailbox, node: &ProvenNode) -> Result<(), StoreError> {
        own_mailboxes::move_registered_with(
            &self.database,
            mailbox,
            node.peer_id(),
            node.address(),
            |transaction| self.rearm_fanouts_in(transaction, mailbox.network()),
        )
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

impl Profile {
    /// The one rotation of an own mailbox: the new write key and, in the same transaction, who is
    /// still to be told of it ([`Profile::rearm_fanouts_in`]) and what `also` writes, which is
    /// given the new version. A crash leaves all of it or nothing.
    ///
    /// # Errors
    /// As [`MailboxVault::rotate`], and those of `also`. Nothing is written then.
    pub(in crate::profile) fn rotate_and_arm(
        &self,
        mailbox: &OwnMailbox,
        clock: &dyn Clock,
        also: impl FnOnce(&Transaction<'_>, u64) -> Result<(), StoreError>,
    ) -> Result<OwnMailbox, StoreError> {
        self.vault
            .rotate_mailbox(&self.database, mailbox, clock, |transaction, version| {
                self.rearm_fanouts_in(transaction, mailbox.network())?;
                also(transaction, version)?;
                #[cfg(test)]
                fault_hook::fail_when_armed()?;
                Ok(())
            })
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

    /// [`MailboxVault::registered_version`] of the node `node_address` names,
    /// for tests only.
    ///
    /// # Errors
    /// As [`MailboxVault::registered_version`].
    #[cfg(feature = "test-support")]
    pub fn registered_version_for_test(
        &self,
        mailbox: &OwnMailbox,
        node_address: &str,
    ) -> Result<Option<u64>, StoreError> {
        let node = ProvenNode::for_tests(node_address)?;
        let accepted = MailboxVault::registered_version(self, mailbox, node.peer_id())?;
        Ok(accepted.map(|accepted| accepted.version()))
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
        MailboxVault::mark_registered(self, mailbox, &ProvenNode::for_tests(node_address)?)?;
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
pub(crate) mod fault_hook {
    //! The test hook of a rotation: a test arms the failure that the next one of
    //! its thread meets after its last write.

    use super::StoreError;
    use crate::hook_slot::{self, Armed, HookSlot};

    type Fault = Box<dyn FnMut() -> Result<(), StoreError>>;

    thread_local! {
        static AFTER_THE_WRITES: HookSlot<Fault> = const { hook_slot::empty() };
    }

    /// Makes every rotation of this test thread meet `fault` at the end of its
    /// transaction until the guard drops.
    pub(crate) fn set(fault: impl FnMut() -> Result<(), StoreError> + 'static) -> Armed<Fault> {
        hook_slot::arm(&AFTER_THE_WRITES, Box::new(fault))
    }

    /// The failure the armed hook returns, if one is armed.
    pub(super) fn fail_when_armed() -> Result<(), StoreError> {
        hook_slot::run(&AFTER_THE_WRITES, |fault| fault()).unwrap_or(Ok(()))
    }
}

#[cfg(test)]
mod tests;
