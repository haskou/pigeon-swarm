// SPDX-License-Identifier: AGPL-3.0-only
//! The node the grants of this device's mailbox name (ADR 0021 section 2.16.1): the
//! node of this run that reads the mailbox.
//!
//! A mailbox is registered at the class U node of the device
//! ([`NodeRoles::own`](crate::NodeRoles::own)), and the store records, per node, the
//! version that node accepted. The registration is local to one node, so after the
//! device moved to another node an earlier node still holds the same version. The
//! node of a grant is therefore not read from those records alone: the messenger notes
//! the node it opened or registered the mailbox at in this run
//! ([`Profile::note_reading_node`]), and a grant names that node when it accepted the
//! mailbox's current version ([`mailbox_node`]). A mailbox with no node noted in this
//! run, or whose noted node did not accept the current version, names none: no grant goes
//! out for it, and a contact reaches this device through the intro queue instead.

use std::{collections::HashMap, sync::Mutex};

use pigeon_crypto::write_grant::GrantNode;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::own_mailboxes::{self, OwnMailbox};

use super::Profile;
use crate::{
    error::SdkError,
    identifiers::NetworkId as SdkNetworkId,
    mailbox_vault::{FIRST_REGISTRATION_VERSION, MailboxVault as _, mailbox_node},
};

/// The node that reads each own mailbox in this open, by network: in memory only. A node noted
/// before the use of its network ended names nothing: the end deletes the record of what it
/// accepted, and a new use begins at a higher version.
#[derive(Default)]
pub(crate) struct ReadingNodes(Mutex<HashMap<Vec<u8>, String>>);

impl ReadingNodes {
    fn note(&self, network: &NetworkId, address: &str) {
        self.locked()
            .insert(network.as_bytes().to_vec(), address.to_owned());
    }

    fn of(&self, network: &NetworkId) -> Option<String> {
        self.locked().get(network.as_bytes()).cloned()
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, HashMap<Vec<u8>, String>> {
        // A map of addresses holds no invariant a panicking holder could break.
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Profile {
    /// Notes that this run reads the mailbox of `network` at the node `address`: the
    /// node the messenger registered it at, or found registered, when it opened the inbox
    /// or ran a rotation round.
    pub(crate) fn note_reading_node(&self, network: &NetworkId, address: &str) {
        self.reading_nodes.note(network, address);
    }

    /// Whether a node is known to have held an inbox of this device in `network`: a record says that
    /// one accepted it, or the mailbox is past its first registration version. The second half is
    /// for a rotation round, which deletes the records of the old version before any node is asked:
    /// the records alone would refuse a device that rotated with its node away. A mailbox at the
    /// first version proves nothing, because it is created before the first dial. No mailbox key is
    /// opened.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the records cannot be read, or the mailbox record is malformed.
    pub(crate) fn inbox_is_registered(&self, network: &NetworkId) -> Result<bool, SdkError> {
        if own_mailboxes::holds_registration(&self.database, network)? {
            return Ok(true);
        }
        let version = own_mailboxes::stored_version(&self.database, network)?;
        Ok(version.is_some_and(|version| version > FIRST_REGISTRATION_VERSION))
    }

    /// The node `mailbox` is read at in this run, as a grant names it, or `None` when none
    /// is noted, it did not accept the current version, or its address is not canonical
    /// (module documentation).
    ///
    /// # Errors
    /// [`SdkError::Store`] when the registration record of the node cannot be read.
    pub(crate) fn own_grant_node(
        &self,
        mailbox: &OwnMailbox,
    ) -> Result<Option<GrantNode>, SdkError> {
        match self.reading_nodes.of(mailbox.network()) {
            Some(address) => mailbox_node(self, mailbox, &address),
            None => Ok(None),
        }
    }

    /// `network` alone when this device has a mailbox there that names a node, else
    /// nothing: the fact of row W10 that a grant has a node to name. The mailbox record is
    /// opened only when the device has one, to read its registration version.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the mailbox or its registration record cannot be read.
    pub(crate) fn mailbox_node_networks(
        &self,
        network: &NetworkId,
    ) -> Result<Vec<NetworkId>, SdkError> {
        let stored = self.load(&SdkNetworkId::from_proto(network.clone()))?;
        let named = match stored {
            Some(mailbox) => self.own_grant_node(&mailbox)?.is_some(),
            None => false,
        };
        Ok(if named {
            vec![network.clone()]
        } else {
            Vec::new()
        })
    }
}

#[cfg(test)]
mod tests;
