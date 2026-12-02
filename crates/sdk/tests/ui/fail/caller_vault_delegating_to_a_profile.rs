// SPDX-License-Identifier: AGPL-3.0-only
//! `MailboxVault` is sealed: a caller vault that delegates to
//! a `Profile` cannot be written, so a messenger cannot be
//! made over a vault that hides the profile's linking state
//! and make a second one (rule A1 of ADR 0025 section 2.8.4).
use pigeon_crypto::clock::Clock;
use pigeon_sdk::{MailboxVault, Profile};
use pigeon_store::{error::StoreError, own_mailboxes::OwnMailbox};

struct DelegatesToAProfile(Profile);

impl MailboxVault for DelegatesToAProfile {
    fn load(&self, network: &pigeon_sdk::NetworkId) -> Result<Option<OwnMailbox>, StoreError> {
        self.0.load(network)
    }

    fn create(
        &self,
        network: &pigeon_sdk::NetworkId,
        clock: &dyn Clock,
    ) -> Result<OwnMailbox, StoreError> {
        self.0.create(network, clock)
    }

    fn rotate(&self, mailbox: &OwnMailbox, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        self.0.rotate(mailbox, clock)
    }

    fn registered_version(
        &self,
        mailbox: &OwnMailbox,
        node_address: &str,
    ) -> Result<Option<u64>, StoreError> {
        self.0.registered_version(mailbox, node_address)
    }

    fn mark_registered(&self, mailbox: &OwnMailbox, node_address: &str) -> Result<(), StoreError> {
        self.0.mark_registered(mailbox, node_address)
    }
}

fn main() {}
