// SPDX-License-Identifier: AGPL-3.0-only
//! The profile as the keeper of the mailbox keys of its device (ADR 0021
//! sections 2.1 and 2.2): [`MailboxVault`] over its database and root key.

use pigeon_crypto::clock::Clock;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{error::StoreError, own_mailboxes::OwnMailbox};

use super::Profile;
use crate::{
    error::SdkError,
    linking::OwnLinking,
    mailbox_vault::{self, MailboxVault, SendPermit, sealed},
};

impl sealed::Sealed for Profile {}

impl MailboxVault for Profile {
    fn linking(&self) -> Option<OwnLinking> {
        Some(self.linking.clone())
    }

    fn refuse_when_removed(&self) -> Result<SendPermit<'_>, SdkError> {
        self.refuse_sending_when_removed()
    }

    fn load(&self, network: &NetworkId) -> Result<Option<OwnMailbox>, StoreError> {
        mailbox_vault::load_mailbox(&self.database, &self.root_key, network)
    }

    fn create(&self, network: &NetworkId, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        mailbox_vault::create_mailbox(&self.database, &self.root_key, network, clock)
    }

    fn rotate(&self, mailbox: &OwnMailbox, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        mailbox_vault::rotate_mailbox(&self.database, &self.root_key, mailbox, clock)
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
}
