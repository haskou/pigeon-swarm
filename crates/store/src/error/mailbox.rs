// SPDX-License-Identifier: AGPL-3.0-only
//! The own mailbox records, their sealed keys and the received write grants.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no key, record content or path.

use thiserror::Error;

/// The own mailbox records, their sealed keys and the received write grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MailboxError {
    /// A stored own-mailbox record, or the name of one, is not exactly what the
    /// store writes (name, format byte, length, canonical public key).
    /// Nothing is rewritten over it.
    #[error("the own mailbox record is malformed")]
    OwnMailboxMalformed,
    /// A stored admission token record, or the name of one, is not exactly what
    /// the store writes (format byte, exact length, canonical token text, the
    /// issuer's canonical address entries). The error names no record, network,
    /// node or token. Nothing is rewritten over it.
    #[error("the admission token record is malformed")]
    AdmissionTokenMalformed,
    /// The network already has a mailbox of this device (ADR 0021 section 2.1:
    /// one mailbox per device and network), or the write key of the version
    /// is already stored. Nothing was written.
    #[error("the device already has this mailbox record")]
    OwnMailboxAlreadyExists,
    /// The stored own mailbox is no longer the one the caller read: another
    /// handle or process advanced it, or it is gone. Nothing was written; read
    /// it again and decide again.
    #[error("the stored own mailbox changed since it was read")]
    OwnMailboxChanged,
    /// The own mailbox was built in memory ([`crate::own_mailboxes::OwnMailbox::in_memory`])
    /// and was never stored, so there is no stored mailbox to advance or to
    /// record a node registration for. A caller error, not a damaged
    /// record. Nothing was sealed, read or written.
    #[error("the own mailbox is not stored")]
    OwnMailboxNotStored,
    /// The write key offered for the next registration version is the one the
    /// mailbox already has. A rotation exists to retire a key (ADR 0021
    /// section 2.6), so the same key is never a new version.
    #[error("the new write key is not new")]
    OwnMailboxWriteKeyNotNew,
    /// The registration version cannot go up: it is already the highest value.
    #[error("the registration version cannot be advanced")]
    OwnMailboxVersionExhausted,
    /// This device does not use the network, or it uses it again since the work began: the use
    /// ended on this device (ADR 0021 section 2.6.2, "The end of the use of a network"). Nothing
    /// was written.
    #[error("the use of the network ended on this device")]
    NetworkNotInUse,
    /// A sealed mailbox key or write key does not open for the mailbox it is
    /// stored for: another root key, an edited record, a key of another kind,
    /// or a record moved to another mailbox or version. The caller opens it
    /// only after the database opened under the same root key, so this is
    /// damage, not a wrong password.
    #[error("the sealed mailbox key does not open for this mailbox")]
    MailboxKeyDoesNotOpen,
    /// A stored received-grant record, or the name of one, is not exactly what
    /// the store writes; nothing is rewritten over it. The sdk returns it too
    /// for a received or carried grant whose node is not a canonical node
    /// address: nothing is stored then (ADR 0021 section 2.16.1, item 3).
    #[error("the received write grant record is malformed")]
    ReceivedGrantMalformed,
    /// A sender device address that is not the canonical name of ADR 0011
    /// section 2.6 (decision S2): 64 lower-case hex digits, a dot, 64 more.
    #[error("the sender device address is not canonical")]
    SenderAddressInvalid,
    /// A grant for another mailbox than the one held for the same sender device and network.
    /// ADR 0021 section 2.1 gives a device one mailbox per network and a rotation keeps the
    /// mailbox, so this is not a rotation; nothing was written.
    #[error("the sender already granted another mailbox in this network")]
    ReceivedGrantMailboxChanged,
    /// A grant at the held version of the same mailbox with another write key or another node;
    /// nothing written.
    #[error("the grant conflicts with the one held at the same version")]
    ReceivedGrantConflict,
    /// The stored grant is no longer the one the caller read, or appeared in
    /// between. Nothing was written; read it again and decide again.
    #[error("the stored write grant changed since it was read")]
    ReceivedGrantChanged,
}
