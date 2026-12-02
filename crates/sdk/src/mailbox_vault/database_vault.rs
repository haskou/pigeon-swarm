// SPDX-License-Identifier: AGPL-3.0-only
//! A [`MailboxVault`] over a database and a root key that no [`Profile`] owns.
//!
//! [`MailboxVault`] is sealed: only this crate implements it, so a vault a
//! caller writes cannot delegate to a [`Profile`] and leave a [`Messenger`]
//! building a second linking state next to the profile's (rule A1 of ADR 0025
//! section 2.8.4). A caller that has a database and its root key of its own
//! (an embedder with its own storage, the tests of this crate) uses this vault.
//! It is no profile, so the messenger over it owns the linking state.
//!
//! [`Profile`]: crate::Profile
//! [`Messenger`]: crate::Messenger

use std::{
    borrow::Borrow,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use pigeon_crypto::{clock::Clock, local_protection::RootKey};
use pigeon_store::{database::Database, error::StoreError, own_mailboxes::OwnMailbox};

use super::{
    MailboxVault, create_mailbox, load_mailbox, mark_registered, registered_version,
    rotate_mailbox, sealed,
};
use crate::identifiers::NetworkId;

/// The mailbox keys of a device, in `database`, sealed under `root_key`.
///
/// A secret holder, like every vault: it has no `Debug`, `Clone` or
/// `Serialize`, and the root key it holds zeroizes on drop.
pub struct DatabaseVault<K: Borrow<RootKey>> {
    database: Database,
    root_key: K,
    /// Whether the record of an accepted registration is written; see
    /// [`DatabaseVault::registration_record_switch`].
    remembers: Arc<AtomicBool>,
}

impl<K: Borrow<RootKey>> DatabaseVault<K> {
    /// A vault over `database` and `root_key` (owned, or a reference that
    /// outlives the vault).
    #[must_use]
    pub fn new(database: Database, root_key: K) -> Self {
        Self {
            database,
            root_key,
            remembers: Arc::new(AtomicBool::new(true)),
        }
    }

    /// The switch of the record of accepted registrations (`true` records, the
    /// default). A test turns it off to play the crash between the answer of a
    /// node and that record (ADR 0021 section 2.3); it stays usable after the
    /// vault was handed to a messenger.
    #[must_use]
    pub fn registration_record_switch(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.remembers)
    }
}

impl<K: Borrow<RootKey>> sealed::Sealed for DatabaseVault<K> {}

impl<K: Borrow<RootKey>> MailboxVault for DatabaseVault<K> {
    fn load(&self, network: &NetworkId) -> Result<Option<OwnMailbox>, StoreError> {
        load_mailbox(&self.database, self.root_key.borrow(), network.as_proto())
    }

    fn create(&self, network: &NetworkId, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        create_mailbox(
            &self.database,
            self.root_key.borrow(),
            network.as_proto(),
            clock,
        )
    }

    fn rotate(&self, mailbox: &OwnMailbox, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        rotate_mailbox(&self.database, self.root_key.borrow(), mailbox, clock)
    }

    fn registered_version(
        &self,
        mailbox: &OwnMailbox,
        node_address: &str,
    ) -> Result<Option<u64>, StoreError> {
        registered_version(&self.database, mailbox, node_address)
    }

    fn mark_registered(&self, mailbox: &OwnMailbox, node_address: &str) -> Result<(), StoreError> {
        if !self.remembers.load(Ordering::SeqCst) {
            return Ok(());
        }
        mark_registered(&self.database, mailbox, node_address)
    }
}
