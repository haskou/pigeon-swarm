// SPDX-License-Identifier: AGPL-3.0-only
//! The write grant of an own mailbox and the load that treats a missing record
//! as a local fault: the two things every sender of a grant of this device
//! shares (ADR 0021 section 2.5; row W10 of the send gate decides whether a grant
//! may go, never how it is built).
//!
//! `OwnMailbox` is a type of `pigeon-store`, so the accessor is an extension
//! trait of this crate: [`OwnMailboxGrant::write_grant`] is the one place that
//! lists the four parts of a grant (network, mailbox id, write key and
//! registration version), and the senders (the provisioning of a new device, a
//! grant sent to a contact, the sibling grants of a rotation round and the
//! registration of the new device's mailboxes) call it.

use pigeon_crypto::write_grant::WriteGrant;
use pigeon_proto::identity_records::NetworkId as ProtoNetworkId;
use pigeon_store::{
    error::{MailboxError, StoreError},
    own_mailboxes::OwnMailbox,
};

use super::MailboxVault;

/// The write grant that a mailbox of this device gives out.
pub(crate) trait OwnMailboxGrant {
    /// The grant of this mailbox: its network, its id, its write key and the
    /// registration version of that key. The key is copied into the grant,
    /// which wipes it on drop.
    fn write_grant(&self) -> WriteGrant;
}

impl OwnMailboxGrant for OwnMailbox {
    fn write_grant(&self) -> WriteGrant {
        WriteGrant::new(
            self.network().clone(),
            self.mailbox_id(),
            self.write_key(),
            self.registration_version(),
        )
    }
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
