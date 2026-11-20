// SPDX-License-Identifier: AGPL-3.0-only
//! The record of which registration version a node accepted for an own mailbox
//! (ADR 0021 sections 2.3 and 2.6, PS-501, PS-569). Layout in [`super`].
//!
//! A registration is local to one node, so a mailbox read from two nodes has two
//! records. The record decides whether a start registers again: a fresh
//! signature over a version the node already holds is other bytes, which the
//! node refuses, and the owner would answer the refusal with a rotation that
//! retires the write key and every grant held for it (ADR 0021 section 2.6).
//! A device must therefore neither send the same version twice nor read a
//! damaged record as "never registered": a record that is not exactly what
//! this module writes, or that names another mailbox than the one asked
//! about, is refused whole ([`MailboxError::OwnMailboxMalformed`]).
//!
//! The record holds no secret (the mailbox id and a version, both known to the
//! node) and is not sealed. When the mailbox moves to a new version, the
//! records of the older one are removed in the same transaction as the move
//! ([`discard_stale_registrations_in`]); the new version is recorded only after
//! a node accepted it ([`mark_registered`]).
//!
//! Every function here takes a mailbox that [`super::load`] returned. A value
//! built by [`OwnMailbox::in_memory`] was never stored, so no registration is
//! recorded, read or listed for it ([`MailboxError::OwnMailboxNotStored`]):
//! activation must not leave a registered record behind for a mailbox the
//! database does not hold (PS-734).

use pigeon_proto::mailbox_id::MailboxId;

use super::OwnMailbox;
use crate::database::{Database, Transaction};
use crate::error::{MailboxError, StoreError};
use crate::mailbox_names::{FORMAT, VERSION_LEN, hex, network_hex, unhex};

/// The prefix of the name of a registered record; the network id in hex, a dot
/// and the node address in hex follow.
const REGISTERED_PREFIX: &str = "mailbox.registered.v1.";
/// Length of a mailbox id in a record.
const MAILBOX_ID_LEN: usize = 32;
/// Length of a registered record: format, mailbox id, version.
const REGISTERED_RECORD_LEN: usize = 1 + MAILBOX_ID_LEN + VERSION_LEN;

/// The name of the record of `network` at the node `node_address`.
fn registered_name(network_hex: &str, node_address: &str) -> String {
    format!(
        "{REGISTERED_PREFIX}{network_hex}.{}",
        hex(node_address.as_bytes())
    )
}

/// The version of `mailbox` that the node at `node_address` accepted, as far as
/// this device recorded it, or `None` when none was (never registered there, or
/// a crash before the record was written).
///
/// # Errors
///
/// [`MailboxError::OwnMailboxNotStored`] for a mailbox built in memory (nothing
/// is read); [`MailboxError::OwnMailboxMalformed`] when the record is not exactly
/// what [`mark_registered`] writes (format byte, exact length) or names another
/// mailbox; [`StoreError::Sqlite`].
pub fn registered_version(
    database: &Database,
    mailbox: &OwnMailbox,
    node_address: &str,
) -> Result<Option<u64>, StoreError> {
    require_stored(mailbox)?;
    let name = registered_name(&network_hex(mailbox.network()), node_address);
    let Some(stored) = database.get(&name)? else {
        return Ok(None);
    };
    let record: &[u8; REGISTERED_RECORD_LEN] = stored
        .as_slice()
        .try_into()
        .map_err(|_| StoreError::Mailbox(MailboxError::OwnMailboxMalformed))?;
    let (format, rest) = record.split_at(1);
    let (stored_id, version) = rest.split_at(MAILBOX_ID_LEN);
    if format != [FORMAT] || stored_id != mailbox.mailbox_id().as_bytes() {
        return Err(StoreError::Mailbox(MailboxError::OwnMailboxMalformed));
    }
    let version = <[u8; VERSION_LEN]>::try_from(version)
        .map_err(|_| StoreError::Mailbox(MailboxError::OwnMailboxMalformed))?;
    Ok(Some(u64::from_be_bytes(version)))
}

/// Records that the node at `node_address` accepted the current registration
/// version of `mailbox`, replacing what was recorded for that node.
///
/// # Errors
///
/// [`MailboxError::OwnMailboxNotStored`] for a mailbox built in memory (nothing
/// is written); [`StoreError::Sqlite`].
pub fn mark_registered(
    database: &Database,
    mailbox: &OwnMailbox,
    node_address: &str,
) -> Result<(), StoreError> {
    require_stored(mailbox)?;
    let name = registered_name(&network_hex(mailbox.network()), node_address);
    database.put(
        &name,
        &encode(&mailbox.mailbox_id(), mailbox.registration_version()),
    )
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

/// The value of a registered record.
fn encode(mailbox_id: &MailboxId, version: u64) -> [u8; REGISTERED_RECORD_LEN] {
    let mut out = [0_u8; REGISTERED_RECORD_LEN];
    out[0] = FORMAT;
    out[1..=MAILBOX_ID_LEN].copy_from_slice(mailbox_id.as_bytes());
    out[1 + MAILBOX_ID_LEN..].copy_from_slice(&version.to_be_bytes());
    out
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

/// The registered records that exist for the network of `mailbox`, one per node
/// that accepted a version of it, in name order.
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
/// is read); [`MailboxError::OwnMailboxMalformed`] for a record name whose node
/// part is not canonical lower-case hex of UTF-8 text; [`StoreError::Sqlite`].
pub fn stale_registrations(
    database: &Database,
    mailbox: &OwnMailbox,
) -> Result<StaleRegistrations, StoreError> {
    require_stored(mailbox)?;
    let prefix = format!("{REGISTERED_PREFIX}{}.", network_hex(mailbox.network()));
    let names = database.names_with_prefix(&prefix)?;
    for name in &names {
        // `names_with_prefix` returns only names that start with the prefix, so
        // a miss cannot happen; it is refused rather than read as an empty part.
        let Some(node_part) = name.strip_prefix(&prefix) else {
            return Err(StoreError::Mailbox(MailboxError::OwnMailboxMalformed));
        };
        let canonical = unhex(node_part).is_some_and(|bytes| String::from_utf8(bytes).is_ok());
        if !canonical {
            return Err(StoreError::Mailbox(MailboxError::OwnMailboxMalformed));
        }
    }
    Ok(StaleRegistrations { names })
}

/// Removes the records of `stale` inside the transaction that moves the mailbox
/// to its next version, so the move and the removal are stored together or not
/// at all. Returns how many records were removed.
///
/// # Errors
///
/// [`StoreError::Sqlite`].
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
