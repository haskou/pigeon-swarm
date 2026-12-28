// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox keys of a draft: [`MailboxVault`] over memory (ADR 0021
//! sections 2.1 and 2.2, ADR 0025 section 2.8.5).
//!
//! The same rules as the vault over the sealed store, with no database: keys
//! are made hedged under the draft's root key handle (ADR 0013 rows 26 and 27),
//! kept sealed under it, and
//! opened again on every read. A mailbox is read as an in-memory
//! [`OwnMailbox`], which the store functions refuse (`OwnMailboxNotStored`), so
//! nothing here can reach a database by mistake. After the draft is erased the
//! vault holds nothing and every call fails with [`KeyFileError::NoProfile`](pigeon_store::error::KeyFileError::NoProfile).

use pigeon_crypto::clock::Clock;
use pigeon_key_protection::handle::mailbox::SealedMailbox;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    error::{MailboxError, StoreError},
    own_mailboxes::{AcceptedVersion, OwnMailbox},
};

use super::secrets::{Registration, Secrets, Shared, locked};
use crate::{
    identifiers::NetworkId as SdkNetworkId,
    mailbox_vault::{FIRST_REGISTRATION_VERSION, MailboxVault, ProvenNode, RegisteringVault},
};

/// The mailbox keys of one draft.
pub(super) struct MemoryVault {
    shared: Shared,
}

impl MemoryVault {
    pub(super) const fn new(shared: Shared) -> Self {
        Self { shared }
    }
}

/// The sealed mailbox of `network`, if the draft has one.
fn find<'a>(secrets: &'a Secrets, network: &NetworkId) -> Option<&'a SealedMailbox> {
    secrets.mailboxes.get(network)
}

/// The stored mailbox that `mailbox` was read from, or
/// [`MailboxError::OwnMailboxChanged`] when it is no longer that one (the
/// compare of the store's compare-and-swap).
fn current<'a>(
    secrets: &'a Secrets,
    mailbox: &OwnMailbox,
) -> Result<&'a SealedMailbox, StoreError> {
    secrets
        .mailboxes
        .get(mailbox.network())
        .filter(|sealed| sealed.is(mailbox))
        .ok_or(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
}

impl MailboxVault for MemoryVault {
    fn load(&self, network: &SdkNetworkId) -> Result<Option<OwnMailbox>, StoreError> {
        let network = network.as_proto();
        let secrets = locked(&self.shared);
        let key = secrets.root_key()?;
        find(&secrets, network)
            .map(|sealed| key.open_sealed(sealed, network))
            .transpose()
    }

    fn create(&self, network: &SdkNetworkId, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        let network = network.as_proto();
        let mut secrets = locked(&self.shared);
        let key = secrets.root_key()?;
        if let Some(existing) = find(&secrets, network) {
            return key.open_sealed(existing, network);
        }
        let (mailbox_key, write_key) = key.generate_mailbox_keys(clock)?;
        let sealed = key.seal_mailbox(&mailbox_key, &write_key, FIRST_REGISTRATION_VERSION)?;
        let opened = key.open_sealed(&sealed, network)?;
        secrets.mailboxes.insert(network.clone(), sealed);
        Ok(opened)
    }

    fn rotate(&self, mailbox: &OwnMailbox, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        let mut secrets = locked(&self.shared);
        let key = secrets.root_key()?;
        let write_key = key.generate_write_key(clock)?;
        let advanced = key.advance_sealed(current(&secrets, mailbox)?, &write_key)?;
        let opened = key.open_sealed(&advanced, mailbox.network())?;
        // The records of the version it leaves go with the step.
        let network = mailbox.network();
        secrets
            .registrations
            .retain(|(registered_network, _), _| registered_network != network);
        secrets.mailboxes.insert(network.clone(), advanced);
        Ok(opened)
    }

    fn registered_version(
        &self,
        mailbox: &OwnMailbox,
        node_peer_id: &[u8],
    ) -> Result<Option<AcceptedVersion>, StoreError> {
        let secrets = locked(&self.shared);
        secrets.root_key()?;
        current(&secrets, mailbox)?;
        let key = (mailbox.network().clone(), node_peer_id.to_owned());
        match secrets.registrations.get(&key) {
            None => Ok(None),
            Some(record) if record.mailbox_id == mailbox.mailbox_id() => {
                Ok(Some(record.accepted.clone()))
            }
            Some(_) => Err(StoreError::Mailbox(MailboxError::OwnMailboxMalformed)),
        }
    }
}

impl RegisteringVault for MemoryVault {
    fn mark_registered(&self, mailbox: &OwnMailbox, node: &ProvenNode) -> Result<(), StoreError> {
        let mut secrets = locked(&self.shared);
        secrets.root_key()?;
        let sealed = current(&secrets, mailbox)?;
        let record = Registration {
            mailbox_id: sealed.mailbox_id(),
            accepted: AcceptedVersion::new(sealed.version(), node.address().clone()),
        };
        let key = (mailbox.network().clone(), node.peer_id().to_owned());
        secrets.registrations.insert(key, record);
        Ok(())
    }

    /// Nobody holds a grant of a draft yet, so the new address is only recorded.
    fn move_registered(&self, mailbox: &OwnMailbox, node: &ProvenNode) -> Result<(), StoreError> {
        self.mark_registered(mailbox, node)
    }
}
