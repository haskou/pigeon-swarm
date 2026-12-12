// SPDX-License-Identifier: AGPL-3.0-only
//! A received grant as [`super::load`] returns it: the public parts of the
//! record and the write key opened under the root key (ADR 0021 section 2.5).
//! The fields are visible to `received_grants` only, which builds the value
//! from a record it has read and checked.

use pigeon_crypto::received_write_key::ReceivedWriteKey;
use pigeon_crypto::write_grant::{GrantNode, ReceivedWriteGrant};
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::MailboxId;

use super::SenderDeviceAddress;

/// A received grant read from the store, with its key opened. A secret type:
/// the key zeroizes on drop; no `Debug`, `Clone` or `Serialize`.
pub struct ReceivedGrant {
    pub(super) sender: SenderDeviceAddress,
    pub(super) network: NetworkId,
    pub(super) mailbox_id: MailboxId,
    pub(super) registration_version: u64,
    pub(super) node: GrantNode,
    pub(super) write_key: ReceivedWriteKey,
}

// The secret field is the zeroizing key type itself, whatever the marker of a
// wrapper says (ADR 0021 section 2.5). The pattern names every field with no
// `..`, so a field added later must be classified here before it compiles.
const _: fn(ReceivedGrant) -> ReceivedWriteKey =
    |ReceivedGrant {
         sender: _,
         network: _,
         mailbox_id: _,
         registration_version: _,
         node: _,
         write_key,
     }| write_key;

impl ReceivedGrant {
    /// The device that sent the grant.
    #[must_use]
    pub const fn sender(&self) -> &SenderDeviceAddress {
        &self.sender
    }

    /// The network the mailbox is in.
    #[must_use]
    pub const fn network(&self) -> &NetworkId {
        &self.network
    }

    /// The mailbox the grant writes to.
    #[must_use]
    pub const fn mailbox_id(&self) -> &MailboxId {
        &self.mailbox_id
    }

    /// The registration version the key belongs to.
    #[must_use]
    pub const fn registration_version(&self) -> u64 {
        self.registration_version
    }

    /// The node that holds the mailbox: a `Put` with this grant goes there and
    /// nowhere else (ADR 0021 section 2.16.1).
    #[must_use]
    pub const fn node(&self) -> &GrantNode {
        &self.node
    }

    /// The write key, to sign `Put` proofs with.
    #[must_use]
    pub const fn write_key(&self) -> &ReceivedWriteKey {
        &self.write_key
    }

    /// The grant as the linking provisioning carries it on to a new device of
    /// the account (ADR 0021 section 2.5, "Received grants are account-wide").
    /// It consumes the loaded grant: the opened key moves into the
    /// [`ReceivedWriteGrant`], so the private key is held once, never beside a
    /// copy. The sender stays with the caller, who read it from [`super::held`].
    #[must_use]
    pub fn into_write_grant(self) -> ReceivedWriteGrant {
        ReceivedWriteGrant::new(
            self.network,
            self.mailbox_id,
            self.write_key,
            self.registration_version,
            self.node,
        )
    }
}
