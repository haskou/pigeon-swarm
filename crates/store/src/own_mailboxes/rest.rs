// SPDX-License-Identifier: AGPL-3.0-only
//! The rest of an own mailbox: the use of its network ended on this device, and a new use takes the
//! same mailbox back (ADR 0021 section 2.6.2, "The end of the use of a network").
//!
//! Record: `mailbox.rest.v1.<network>`, the bytes of `mailbox.own.v1.<network>` as they were. A
//! network has one of the two and never both. The mailbox key stays because a contact refuses a
//! grant for another mailbox of the same device and network; the write keys, the registered records
//! and the admission tokens go, so nothing here can sign for the mailbox until [`wake_in`] stores a
//! new write key at the next version.

use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_proto::identity_records::NetworkId;

use super::records::{MailboxRecord, mailbox_name, malformed, write_key_name, write_key_prefix};
use super::registered::network_prefix;
use super::{require_written, write_key_record};
use crate::database::{Database, RawRecords, Transaction, range_of_prefix};
use crate::error::{MailboxError, StoreError};
use crate::mailbox_names::network_hex;

/// The prefix of the name of a resting mailbox; the network id in hex follows.
const REST_PREFIX: &str = "mailbox.rest.v1.";

fn rest_name(network: &NetworkId) -> String {
    format!("{REST_PREFIX}{}", network_hex(network))
}

/// Whether this device uses `network`: it holds an own mailbox there. The record is not decoded.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn is_in_use_in(
    transaction: &Transaction<'_>,
    network: &NetworkId,
) -> Result<bool, StoreError> {
    Ok(transaction.get(&mailbox_name(network))?.is_some())
}

/// Whether the use of `network` ended on this device and no new use began. The record is not
/// decoded.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn is_resting(database: &Database, network: &NetworkId) -> Result<bool, StoreError> {
    Ok(database.get(&rest_name(network))?.is_some())
}

/// As [`is_resting`], inside a [`Transaction`].
///
/// # Errors
///
/// As [`is_resting`].
pub fn is_resting_in(
    transaction: &Transaction<'_>,
    network: &NetworkId,
) -> Result<bool, StoreError> {
    Ok(transaction.get(&rest_name(network))?.is_some())
}

/// How many networks this device uses.
pub(crate) fn count_in(transaction: &Transaction<'_>) -> Result<usize, StoreError> {
    let names = RawRecords::names_with_prefix(transaction, super::records::MAILBOX_PREFIX)?;
    Ok(names.len())
}

/// Puts the own mailbox of `network` to rest: its record moves to the resting name with the same
/// bytes, and every write key of the mailbox and every registered record of the network goes. The
/// caller asked [`is_in_use_in`] before.
///
/// # Errors
///
/// [`MailboxError::OwnMailboxMalformed`] for a record that is not there or does not decode, and for
/// a mailbox that rests in the network already; [`StoreError::BackendFault`]. The caller returns
/// the error from its closure to roll the transaction back.
pub(crate) fn rest_in(
    transaction: &Transaction<'_>,
    network: &NetworkId,
) -> Result<(), StoreError> {
    let name = mailbox_name(network);
    let stored = transaction.get(&name)?.ok_or_else(malformed)?;
    let mailbox_id = MailboxRecord::decode(&stored)?.mailbox_public.mailbox_id();
    require_written(
        transaction.put_if_absent(&rest_name(network), &stored)?,
        malformed(),
    )?;
    transaction.delete(&name)?;
    for prefix in [write_key_prefix(&mailbox_id), network_prefix(network)] {
        let (first, end) = range_of_prefix(&prefix);
        transaction.delete_name_range(&first, &end)?;
    }
    Ok(())
}

/// Takes the resting mailbox of `network` back into use at the next registration version, with
/// `new_write_key`, sealed under `root_key` for the same mailbox. The version, or `None` when no
/// mailbox rests there: nothing is written then.
///
/// # Errors
///
/// - [`MailboxError::OwnMailboxMalformed`]: the resting record does not decode, or the network has
///   an own mailbox beside it.
/// - [`MailboxError::OwnMailboxVersionExhausted`]: the version cannot go up.
/// - [`StoreError::Protection`] or [`StoreError::Crypto`]: the key cannot be sealed.
///
/// The caller returns the error from its closure to roll the transaction back.
pub fn wake_in(
    transaction: &Transaction<'_>,
    root_key: &RootKey,
    network: &NetworkId,
    new_write_key: &MailboxWriteKey,
) -> Result<Option<u64>, StoreError> {
    let name = rest_name(network);
    let Some(stored) = transaction.get(&name)? else {
        return Ok(None);
    };
    let record = MailboxRecord::decode(&stored)?;
    let mailbox_id = record.mailbox_public.mailbox_id();
    let version = record.version.checked_add(1).ok_or(StoreError::Mailbox(
        MailboxError::OwnMailboxVersionExhausted,
    ))?;
    let write_record = write_key_record(root_key, &mailbox_id, new_write_key)?;
    let next = MailboxRecord::with_version(&stored, version)?;
    require_written(
        transaction.put_if_absent(&mailbox_name(network), &next)?,
        malformed(),
    )?;
    require_written(
        transaction.put_if_absent(
            &write_key_name(&mailbox_id, version),
            &write_record.encode(),
        )?,
        malformed(),
    )?;
    transaction.delete(&name)?;
    Ok(Some(version))
}
