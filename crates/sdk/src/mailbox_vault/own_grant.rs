// SPDX-License-Identifier: AGPL-3.0-only
//! The write grant of an own mailbox and the load that treats a missing record
//! as a local fault: the two things every sender of a grant of this device
//! shares (ADR 0021 section 2.5; row W10 of the send gate decides whether a grant
//! may go, never how it is built).
//!
//! [`mailbox_node`] is the one rule that names the node of a grant.
//!
//! `OwnMailbox` is a type of `pigeon-store`, so the accessor is an extension
//! trait of this crate: [`OwnMailboxGrant::write_grant`] is the one place that
//! lists the five parts of a grant (network, mailbox id, write key,
//! registration version and the node that holds the mailbox), and the senders (the provisioning
//! of a new device, a grant sent to a contact, the sibling grants of a rotation round and the
//! registration of the new device's mailboxes) call it.

use pigeon_crypto::write_grant::{GrantNode, WriteGrant};
use pigeon_proto::identity_records::NetworkId as ProtoNetworkId;
use pigeon_store::{
    error::{MailboxError, StoreError},
    own_mailboxes::OwnMailbox,
};

use super::MailboxVault;
use crate::{error::SdkError, grant_node::node_of_address};

/// The write grant that a mailbox of this device gives out.
pub(crate) trait OwnMailboxGrant {
    /// The grant of this mailbox: its network, its id, its write key, the
    /// registration version of that key and the node that holds the mailbox. The
    /// key is copied into the grant, which wipes it on drop.
    fn write_grant(&self, node: GrantNode) -> WriteGrant;
}

impl OwnMailboxGrant for OwnMailbox {
    fn write_grant(&self, node: GrantNode) -> WriteGrant {
        WriteGrant::new(
            self.network().clone(),
            self.mailbox_id(),
            self.write_key(),
            self.registration_version(),
            node,
        )
    }
}

/// The node a grant of `mailbox` names: `reading_node`, the node of this run that reads the
/// mailbox, when it accepted the current registration version and its address is canonical;
/// else `None`, and no grant goes out for the mailbox (ADR 0021 section 2.16.1, item 2). The one
/// place of this rule: the rotation, the registration of a new device, the linking bundle and the
/// grant a contact gets all call it.
///
/// # Errors
/// [`SdkError::Store`] when the registration record of the node cannot be read.
pub(crate) fn mailbox_node(
    vault: &impl MailboxVault,
    mailbox: &OwnMailbox,
    reading_node: &str,
) -> Result<Option<GrantNode>, SdkError> {
    let accepted = vault.registered_version(mailbox, reading_node)?;
    if accepted != Some(mailbox.registration_version()) {
        return Ok(None);
    }
    Ok(node_of_address(reading_node).ok())
}

/// The mailbox of this device in `network`, for a caller that knows the record
/// exists because the store or a gate named the network a moment ago.
///
/// # Errors
/// [`MailboxError::OwnMailboxChanged`] when there is no record: it is a local
/// fault (another handle removed it), never a mailbox to leave out silently
/// and never a second reason a grant may not go. [`StoreError`] for the other
/// store failures.
pub(crate) fn load_own_mailbox_or_fault(
    vault: &impl MailboxVault,
    network: &ProtoNetworkId,
) -> Result<OwnMailbox, StoreError> {
    super::load_for(vault, network)?.ok_or(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
}

#[cfg(test)]
mod tests;
