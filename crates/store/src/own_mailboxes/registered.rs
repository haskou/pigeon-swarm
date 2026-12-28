// SPDX-License-Identifier: AGPL-3.0-only
//! The record of which registration version a node accepted for an own mailbox, and of the address
//! the grants of that version name (ADR 0021 sections 2.3 and 2.6; layout in [`super`]).
//!
//! A registration is local to one node, so a mailbox read from two nodes has two records. The
//! node is named by the peer id its handshake proved, so another address of it finds the same
//! record. The record decides whether a start registers again: a fresh signature over a version
//! the node already holds is other bytes, which the node refuses, and the owner would answer with
//! a rotation that retires the write key and every grant held for it. A device therefore never
//! sends one version twice and never reads a damaged record as "never registered": a value that
//! is not exactly what this module writes, or names another mailbox, is refused whole
//! ([`MailboxError::OwnMailboxMalformed`]). The record holds no secret and is not sealed. Records
//! of an older version go in the transaction that moves the mailbox
//! ([`discard_stale_registrations_in`]); the new one is written only after a node accepted it
//! ([`mark_registered`]). A mailbox built by [`OwnMailbox::in_memory`] records nothing
//! ([`MailboxError::OwnMailboxNotStored`]). Notes: ADR 0021 section 2.5.3, `registered.rs`.

use pigeon_core::record::{RecordReader, RecordWriter};
use pigeon_crypto::hex;
use pigeon_crypto::write_grant::GrantNode;
use pigeon_proto::challenge::MAX_NODE_PEER_ID_BYTES;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::MAILBOX_ID_BYTES;

use super::OwnMailbox;
use super::records::{layout, malformed};
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{MailboxError, StoreError};
use crate::mailbox_names::{FORMAT, network_hex};

/// The prefix of the name of a registered record; the network id in hex, a dot
/// and the peer id bytes of the node in hex follow.
const REGISTERED_PREFIX: &str = "mailbox.registered.v1.";

/// What this device recorded of a node that accepted a version of an own
/// mailbox. Public data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedVersion {
    version: u64,
    address: GrantNode,
}

impl AcceptedVersion {
    /// `version`, accepted by a node reached at `address`.
    #[must_use]
    pub const fn new(version: u64, address: GrantNode) -> Self {
        Self { version, address }
    }

    /// The accepted version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The address of the node that the grants of this version name.
    #[must_use]
    pub const fn address(&self) -> &GrantNode {
        &self.address
    }

    /// The value of a registered record of `mailbox`.
    fn encode(&self, mailbox: &OwnMailbox) -> Vec<u8> {
        let mut out = RecordWriter::new(FORMAT);
        out.put(mailbox.mailbox_id().as_bytes());
        out.put_u64(self.version);
        // A `GrantNode` is 1 to 255 bytes, so its length byte cannot fail.
        out.put_u8(u8::try_from(self.address.as_bytes().len()).unwrap_or(u8::MAX));
        out.put(self.address.as_bytes());
        out.finish()
    }

    /// The registered record `stored` of `mailbox`, read strictly.
    fn decode(stored: &[u8], mailbox: &OwnMailbox) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open(stored, FORMAT).map_err(layout)?;
        if reader.array::<MAILBOX_ID_BYTES>().map_err(layout)? != *mailbox.mailbox_id().as_bytes() {
            return Err(malformed());
        }
        let version = reader.u64().map_err(layout)?;
        let address =
            GrantNode::new(reader.prefixed_u8().map_err(layout)?).map_err(|_| malformed())?;
        reader.finish().map_err(layout)?;
        Ok(Self { version, address })
    }
}

/// The start of the name of every registered record of `network`.
/// It ends in a dot, which hex has not, so no other network starts with it.
pub(super) fn network_prefix(network: &NetworkId) -> String {
    format!("{REGISTERED_PREFIX}{}.", network_hex(network))
}

/// Whether a record says that a node accepted a version of the own mailbox of `network`. It reads
/// the names of the records alone: which node, which version and whether the record reads back are
/// not looked at.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn holds_registration(database: &Database, network: &NetworkId) -> Result<bool, StoreError> {
    Ok(!database
        .names_with_prefix(&network_prefix(network))?
        .is_empty())
}

/// The name of the record of `mailbox` at the node whose peer id is
/// `node_peer_id`: 1 to 255 bytes, else [`MailboxError::OwnMailboxMalformed`].
fn registered_name(mailbox: &OwnMailbox, node_peer_id: &[u8]) -> Result<String, StoreError> {
    if !(1..=MAX_NODE_PEER_ID_BYTES).contains(&node_peer_id.len()) {
        return Err(malformed());
    }
    Ok(network_prefix(mailbox.network()) + &hex::encode(node_peer_id))
}

/// The version of `mailbox` that the node of `node_peer_id` accepted and the
/// address recorded with it, or `None` when none was (never registered there, or
/// a crash before the record was written).
///
/// # Errors
///
/// [`MailboxError::OwnMailboxNotStored`] for a mailbox built in memory (nothing
/// is read); [`MailboxError::OwnMailboxMalformed`] when the record is not exactly
/// what [`mark_registered`] writes or names another mailbox, or for a peer id
/// that is not 1 to 255 bytes; [`StoreError::BackendFault`].
pub fn registered_version(
    database: &Database,
    mailbox: &OwnMailbox,
    node_peer_id: &[u8],
) -> Result<Option<AcceptedVersion>, StoreError> {
    require_stored(mailbox)?;
    read(database, mailbox, &registered_name(mailbox, node_peer_id)?)
}

/// The record `name` of `mailbox`, inside a transaction or outside one.
fn read(
    reader: &impl RawRecords,
    mailbox: &OwnMailbox,
    name: &str,
) -> Result<Option<AcceptedVersion>, StoreError> {
    reader
        .get(name)?
        .map(|stored| AcceptedVersion::decode(&stored, mailbox))
        .transpose()
}

/// Records that the node of `node_peer_id`, reached at `address`, accepted the
/// current registration version of `mailbox`, replacing what was recorded for
/// that node. The peer id is the one the handshake proved.
///
/// # Errors
///
/// [`MailboxError::OwnMailboxNotStored`] for a mailbox built in memory and
/// [`MailboxError::OwnMailboxMalformed`] for a peer id that is not 1 to 255
/// bytes (nothing is written); [`StoreError::BackendFault`].
pub fn mark_registered(
    database: &Database,
    mailbox: &OwnMailbox,
    node_peer_id: &[u8],
    address: &GrantNode,
) -> Result<(), StoreError> {
    mark_registered_with(database, mailbox, node_peer_id, address, |_| Ok(()))
}

/// As [`mark_registered`], and runs `also` in the same transaction; its error rolls the record
/// back.
///
/// # Errors
///
/// Those of [`mark_registered`] and of `also`.
pub fn mark_registered_with(
    database: &Database,
    mailbox: &OwnMailbox,
    node_peer_id: &[u8],
    address: &GrantNode,
    also: impl FnOnce(&Transaction<'_>) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    require_stored(mailbox)?;
    let name = registered_name(mailbox, node_peer_id)?;
    let accepted = accepted_now(mailbox, address).encode(mailbox);
    database.transaction(|transaction| {
        RawRecords::put(transaction, &name, &accepted)?;
        also(transaction)
    })
}

/// Replaces the address recorded for the node of `node_peer_id`, which holds the
/// current version of `mailbox`, with `address`, and runs `also` in the same
/// transaction; its error rolls the address back.
///
/// # Errors
///
/// [`MailboxError::OwnMailboxChanged`] when the record no longer says that the
/// node holds the version of `mailbox` (another handle moved it on; nothing is
/// written); the errors of [`mark_registered`] and of `also`.
pub fn move_registered_with(
    database: &Database,
    mailbox: &OwnMailbox,
    node_peer_id: &[u8],
    address: &GrantNode,
    also: impl FnOnce(&Transaction<'_>) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    require_stored(mailbox)?;
    let name = registered_name(mailbox, node_peer_id)?;
    database.transaction(|transaction| {
        let held = read(transaction, mailbox, &name)?;
        if held.map(|held| held.version) != Some(mailbox.registration_version()) {
            return Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged));
        }
        RawRecords::put(
            transaction,
            &name,
            &accepted_now(mailbox, address).encode(mailbox),
        )?;
        also(transaction)
    })
}

/// The current version of `mailbox`, accepted by a node reached at `address`.
fn accepted_now(mailbox: &OwnMailbox, address: &GrantNode) -> AcceptedVersion {
    AcceptedVersion::new(mailbox.registration_version(), address.clone())
}

/// Refuses a mailbox that holds no stored bytes: one built by
/// [`OwnMailbox::in_memory`]. A loaded mailbox always holds the bytes of its
/// record, which are never empty (the record has a fixed length).
///
/// # Errors
///
/// [`MailboxError::OwnMailboxNotStored`] for a mailbox built in memory.
pub(super) fn require_stored(mailbox: &OwnMailbox) -> Result<(), StoreError> {
    if mailbox.stored.is_empty() {
        return Err(StoreError::Mailbox(MailboxError::OwnMailboxNotStored));
    }
    Ok(())
}

/// The registered records of one network that a move to the next version makes
/// stale, read before the transaction of the move. Only
/// [`stale_registrations`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleRegistrations {
    names: Vec<String>,
}

impl StaleRegistrations {
    /// How many records the step will remove.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.names.len()
    }

    /// Whether there is no record to remove.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
}

/// The registered records that exist for the network of `mailbox`, in name
/// order: every name under the prefix of the network, whatever its node part is,
/// so no name can hold up the rotation that shuts out a revoked device.
///
/// Read before the transaction of the move, like every read of this store (the
/// compare-and-swap of the move checks the mailbox again). A record written by
/// another handle after this read stays behind, stale: it names an older
/// version than the mailbox has, which is read as "not registered at this
/// version", so it costs nothing.
///
/// # Errors
///
/// [`MailboxError::OwnMailboxNotStored`] for a mailbox built in memory (nothing
/// is read); [`StoreError::BackendFault`].
pub fn stale_registrations(
    database: &Database,
    mailbox: &OwnMailbox,
) -> Result<StaleRegistrations, StoreError> {
    require_stored(mailbox)?;
    let names = database.names_with_prefix(&network_prefix(mailbox.network()))?;
    Ok(StaleRegistrations { names })
}

/// Removes the records of `stale` inside the transaction that moves the mailbox
/// to its next version, so the move and the removal are stored together or not
/// at all. Returns how many records were removed.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn discard_stale_registrations_in(
    transaction: &Transaction<'_>,
    stale: &StaleRegistrations,
) -> Result<usize, StoreError> {
    let mut removed = 0;
    for name in &stale.names {
        removed += usize::from(transaction.delete(name)?);
    }
    Ok(removed)
}
