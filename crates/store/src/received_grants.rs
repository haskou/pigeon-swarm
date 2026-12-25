// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants this account received, per sender device and network: the mailbox, the
//! registration version, the node that holds the mailbox and the sealed private write key (ADR 0021
//! section 2.5, "Received grants are account-wide").
//!
//! A grant belongs to the whole account, so a record is keyed by the sender, never by the
//! receiving device. The key is a `ReceivedWriteKey` sealed under the root key, stored only in
//! `SQLCipher` and never an own write key; [`ReceivedGrant`] is a secret type (no `Debug`,
//! `Clone` or `Serialize`) and no error here carries a key, an address, a network or a mailbox id.
//! Record `grant.v1.<sender device address>.<network>`, format 3, 136 bytes plus the node (1 to
//! 255 bytes); a name or value that is not exactly what this module writes is refused whole
//! (`ReceivedGrantMalformed`).
//! One mailbox per sender device and network: a lower version is ignored, a higher one replaces
//! it (and names its node), a grant for another mailbox is refused (`ReceivedGrantMailboxChanged`),
//! and so is a grant at the held version with another key or another node
//! (`ReceivedGrantConflict`); at the held version and key, another address of the same node
//! replaces the address alone. Sender and network are in the name only (accepted risk R7).
//! [`store`] compares before any key work, so a repeated grant costs at most one derivation.
//! Layout, reasons and the checks that stay with the session layer: ADR 0021 section 2.5.3,
//! `received_grants.rs`.

mod address;
mod loaded;
mod records;

use std::cmp::Ordering;
use std::collections::BTreeSet;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device_auth::DEVICE_ADDRESS_HASH_LEN;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::mailbox_write_key::MailboxWritePublicKey;
use pigeon_crypto::received_write_key::ReceivedWriteKey;
use pigeon_crypto::write_grant::{GrantNode, ReceivedWriteGrant};
use pigeon_proto::identity_records::NetworkId;

pub use self::address::{SenderAccountId, SenderDeviceAddress, SenderDeviceKeyHash};
pub use self::loaded::ReceivedGrant;
pub(crate) use self::records::GRANT_PREFIX;
use self::records::{
    GrantRecord, account_prefix, account_range, grant_name, name_parts, sender_and_network_text,
    sender_range,
};
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{MailboxError, StoreError};
use crate::mailbox_names::open_error;

/// Whether two nodes named by grants are one node, reached at two addresses.
pub type SameNode<'a> = &'a dyn Fn(&GrantNode, &GrantNode) -> bool;

/// Which grant a [`store`] call left in the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantOutcome {
    /// No grant was held for the sender and network; this one is stored.
    Stored,
    /// A grant of a lower registration version was replaced, or the address of
    /// the node at the held version.
    Replaced,
    /// The stored grant is at a higher version, or is the very same grant;
    /// nothing was written (ADR 0021 section 2.5: a lower version is ignored).
    Ignored,
}

/// Stores `grant`, received from `sender`, as the grant for that sender and the
/// grant's network: a first grant is stored, a higher registration version of
/// the same mailbox replaces the held one, a lower or identical one is
/// ignored. The held version and key at another address of the same node replace
/// the address and nothing else: the last one received holds. `same_node` says
/// whether two nodes are one, because this crate reads no address. One statement
/// for the write, a compare-and-swap on the held bytes.
///
/// # Errors
///
/// [`MailboxError::ReceivedGrantMailboxChanged`] for another mailbox id than the
/// held one, [`MailboxError::ReceivedGrantConflict`] for another write key or another
/// node at the held version (another node comes only with a higher version),
/// [`MailboxError::ReceivedGrantChanged`] when another handle
/// wrote the record in between (read again and decide again),
/// [`MailboxError::ReceivedGrantMalformed`] for a held record that is not
/// exactly what this module writes (it is not overwritten),
/// [`StoreError::Protection`] or [`StoreError::Crypto`] when the key cannot be
/// sealed, [`StoreError::BackendFault`]. Nothing is written on any error.
pub fn store(
    database: &Database,
    root_key: &RootKey,
    sender: &SenderDeviceAddress,
    grant: &ReceivedWriteGrant,
    same_node: SameNode<'_>,
) -> Result<GrantOutcome, StoreError> {
    store_with(database, root_key, sender, grant, same_node)
}

/// As [`store`], inside a [`Transaction`]: the write is stored with the other
/// writes of the transaction or not at all (the grants of a linked
/// device and the removal of the key its linking offered commit together). The
/// read goes through the same `transaction` as the write, so it sees the writes
/// made earlier in it and cannot be on another connection. A lost
/// compare-and-swap is the same [`MailboxError::ReceivedGrantChanged`], which the
/// caller returns from its closure to roll the transaction back.
///
/// # Errors
///
/// As [`store`].
pub fn store_in(
    transaction: &Transaction<'_>,
    root_key: &RootKey,
    sender: &SenderDeviceAddress,
    grant: &ReceivedWriteGrant,
    same_node: SameNode<'_>,
) -> Result<GrantOutcome, StoreError> {
    store_with(transaction, root_key, sender, grant, same_node)
}

fn store_with(
    writer: &impl RawRecords,
    root_key: &RootKey,
    sender: &SenderDeviceAddress,
    grant: &ReceivedWriteGrant,
    same_node: SameNode<'_>,
) -> Result<GrantOutcome, StoreError> {
    // The held record is read and compared first: a grant that changes
    // nothing, or one this module refuses, costs no key derivation and no seal
    // (peer-driven cost, ADR 0021 section 2.5).
    let name = grant_name(sender, grant.network_id());
    let Some(stored) = writer.get(&name)? else {
        let new = sealed_record(root_key, grant)?;
        return if writer.put_if_absent(&name, &new.encode())? {
            Ok(GrantOutcome::Stored)
        } else {
            Err(StoreError::Mailbox(MailboxError::ReceivedGrantChanged))
        };
    };
    let held = GrantRecord::decode(&stored)?;
    if held.mailbox_id != *grant.mailbox_id() {
        return Err(StoreError::Mailbox(
            MailboxError::ReceivedGrantMailboxChanged,
        ));
    }
    let new = match grant.registration_version().cmp(&held.version) {
        Ordering::Less => return Ok(GrantOutcome::Ignored),
        Ordering::Equal => {
            // One version has one key and one node; the key is named by its
            // public half, never by the scalar bytes, which have several
            // encodings. Another node or key comes only with a higher version,
            // so a delayed or replayed grant of this one cannot move them.
            let same_address = grant.node() == &held.node;
            let at_the_node = same_address || same_node(grant.node(), &held.node);
            if !at_the_node || write_public_of(grant)? != held.write_public {
                return Err(StoreError::Mailbox(MailboxError::ReceivedGrantConflict));
            }
            if same_address {
                return Ok(GrantOutcome::Ignored);
            }
            GrantRecord {
                node: grant.node().clone(),
                ..held
            }
        }
        Ordering::Greater => sealed_record(root_key, grant)?,
    };
    if writer.replace_if(&name, &stored, &new.encode())? {
        Ok(GrantOutcome::Replaced)
    } else {
        Err(StoreError::Mailbox(MailboxError::ReceivedGrantChanged))
    }
}

/// The record of `grant`, its key sealed under `root_key`: one public-key
/// derivation and one seal.
fn sealed_record(
    root_key: &RootKey,
    grant: &ReceivedWriteGrant,
) -> Result<GrantRecord, StoreError> {
    let write_public = write_public_of(grant)?;
    count_key_work(KeyWork::Seal);
    Ok(GrantRecord {
        mailbox_id: *grant.mailbox_id(),
        version: grant.registration_version(),
        sealed: grant.write_key().wrap(root_key, grant.mailbox_id())?,
        write_public,
        node: grant.node().clone(),
    })
}

/// The public half of the key of `grant`: the identity of the key (ADR 0021
/// section 2.5).
fn write_public_of(grant: &ReceivedWriteGrant) -> Result<MailboxWritePublicKey, StoreError> {
    count_key_work(KeyWork::PublicKey);
    Ok(grant.write_key().public_key()?)
}

/// The key work of a [`store`] call, counted by the order tests of this module.
#[derive(Clone, Copy)]
enum KeyWork {
    /// One derivation of the public half of a write key.
    PublicKey,
    /// One seal of a write key under the root key.
    Seal,
}

/// Counts one piece of key work for the tests of this module, which pin that a
/// grant that changes nothing costs none.
#[cfg(test)]
fn count_key_work(work: KeyWork) {
    tests::count(work);
}

/// Nothing is counted outside tests.
#[cfg(not(test))]
const fn count_key_work(_work: KeyWork) {}

/// The grant held for `sender` and `network`, with its key opened, or `None`.
///
/// # Errors
///
/// [`MailboxError::ReceivedGrantMalformed`] for a record that is not exactly what
/// this module writes, [`MailboxError::MailboxKeyDoesNotOpen`] for a sealed key
/// that does not open for its record (another root key, an edit, a key of
/// another kind or mailbox), [`StoreError::Protection`] for a format version
/// or length the writer cannot produce, [`StoreError::BackendFault`].
pub fn load(
    database: &Database,
    root_key: &RootKey,
    sender: &SenderDeviceAddress,
    network: &NetworkId,
) -> Result<Option<ReceivedGrant>, StoreError> {
    let Some(stored) = database.get(&grant_name(sender, network))? else {
        return Ok(None);
    };
    let record = GrantRecord::decode(&stored)?;
    let write_key = ReceivedWriteKey::open_sealed(
        root_key,
        &record.sealed,
        &record.mailbox_id,
        &record.write_public,
    )
    .map_err(open_error)?;
    Ok(Some(ReceivedGrant {
        sender: sender.clone(),
        network: network.clone(),
        mailbox_id: record.mailbox_id,
        registration_version: record.version,
        node: record.node,
        write_key,
    }))
}

/// The registration version held for `sender` and `network`, or `None`. Reads
/// the public header only: no key is opened, so it needs no root key (the
/// check "this device holds no grant of the current version from that
/// device", ADR 0021 section 2.5).
///
/// # Errors
///
/// [`MailboxError::ReceivedGrantMalformed`], [`StoreError::BackendFault`].
pub fn held_version(
    database: &Database,
    sender: &SenderDeviceAddress,
    network: &NetworkId,
) -> Result<Option<u64>, StoreError> {
    database
        .get(&grant_name(sender, network))?
        .map(|stored| GrantRecord::decode(&stored).map(|record| record.version))
        .transpose()
}

/// The sender and network of every grant held, in name order, from the record names alone: no
/// record is read, so it counts and lists grants for the removal preview. What the linking
/// provisioning walks is [`held_with_nodes`].
///
/// # Errors
///
/// [`MailboxError::ReceivedGrantMalformed`] for a record name that is not the
/// canonical name of a grant, [`StoreError::BackendFault`].
pub fn held(database: &Database) -> Result<Vec<(SenderDeviceAddress, NetworkId)>, StoreError> {
    database
        .names_with_prefix(GRANT_PREFIX)?
        .iter()
        .map(|name| name_parts(name))
        .collect()
}

/// The sender, network and node of every grant held, in name order: what the linking
/// provisioning walks to size the grants it carries to a new device. Reads the public fields of
/// each record only: no key is opened, so it needs no root key.
///
/// # Errors
///
/// [`MailboxError::ReceivedGrantMalformed`] for a record name that is not the canonical name of a
/// grant, for a record that is malformed or gone since its name was listed,
/// [`StoreError::BackendFault`].
pub fn held_with_nodes(
    database: &Database,
) -> Result<Vec<(SenderDeviceAddress, NetworkId, GrantNode)>, StoreError> {
    database
        .names_with_prefix(GRANT_PREFIX)?
        .iter()
        .map(|name| {
            let (sender, network) = name_parts(name)?;
            let stored = database
                .get(name)?
                .ok_or(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))?;
            let record = GrantRecord::decode(&stored)?;
            Ok((sender, network, record.node))
        })
        .collect()
}

/// Whether this device holds a write grant from any device of `account`, in any network: names
/// only, over the names that start with `grant.v1.<account hex>.`. A grant is held only for a
/// correspondent the other account accepted (ADR 0021 section 2.5), so a grant of any of its
/// devices says that the account answered. No record is read, no key is opened and no root key
/// is needed.
///
/// Every name in the range must be the canonical name of a grant: a name that is not is an error
/// and never counts as "no grant", because the answer "no grant" stands for a request nobody
/// answered and must not hide a possible loss.
///
/// # Errors
///
/// [`MailboxError::ReceivedGrantMalformed`] for a name in the range that is not the canonical
/// name of a grant of `account`, [`StoreError::BackendFault`].
pub fn holds_any_of_account(
    database: &Database,
    account: &SenderAccountId,
) -> Result<bool, StoreError> {
    any_name_of_account(database, account)
}

/// As [`holds_any_of_account`], inside `transaction`.
///
/// # Errors
///
/// As [`holds_any_of_account`].
pub fn holds_any_of_account_in(
    transaction: &Transaction<'_>,
    account: &SenderAccountId,
) -> Result<bool, StoreError> {
    any_name_of_account(transaction, account)
}

/// The body of [`holds_any_of_account`].
fn any_name_of_account(
    rows: &impl RawRecords,
    account: &SenderAccountId,
) -> Result<bool, StoreError> {
    let names = rows.names_with_prefix(&account_prefix(account))?;
    for name in &names {
        let (sender, _network) = name_parts(name)?;
        if sender.account_part() != *account {
            return Err(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed));
        }
    }
    Ok(!names.is_empty())
}

/// The device key hashes of the devices of the account `account_id` that gave a grant, from the
/// names of the grants of that account alone. A name counts for the device whose revocation
/// ([`crate::revoked_keys::delete_rows_in`]) deletes it, so one whose network is not canonical
/// counts too and hides no other; a name whose sender is not canonical is of no device and is
/// skipped.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn sender_key_hashes_of(
    database: &Database,
    account_id: &AccountId,
) -> Result<BTreeSet<[u8; DEVICE_ADDRESS_HASH_LEN]>, StoreError> {
    sender_key_hashes(database, account_id)
}

/// As [`sender_key_hashes_of`], as `transaction` sees the grants, with its own writes.
pub(crate) fn sender_key_hashes_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<BTreeSet<[u8; DEVICE_ADDRESS_HASH_LEN]>, StoreError> {
    sender_key_hashes(transaction, account_id)
}

/// The one listing of the devices of an account that gave a grant.
fn sender_key_hashes(
    records: &impl RawRecords,
    account_id: &AccountId,
) -> Result<BTreeSet<[u8; DEVICE_ADDRESS_HASH_LEN]>, StoreError> {
    let names =
        records.names_with_prefix(&account_prefix(&SenderAccountId(*account_id.as_bytes())))?;
    Ok(names
        .iter()
        .filter_map(|name| sender_and_network_text(name))
        .map(|(sender, _)| sender.key_hash_part().0)
        .collect())
}

/// Removes, inside `transaction`, every grant of `sender` in every network, and
/// returns how many were there: the grants a device gave stop with its key
/// (ADR 0011 section 2.6, merge list, point 6.5; a revoked device's write key
/// is dead at rest and must not travel on to a new device by the linking
/// provisioning). A range on the primary key over the names of the sender's
/// grants (`records::sender_range`), which holds no grant of another sender.
/// Only [`crate::revoked_keys::delete_rows_in`] calls it, for a key that holds a grant.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub(crate) fn delete_sender_in(
    transaction: &Transaction<'_>,
    sender: &SenderDeviceAddress,
) -> Result<usize, StoreError> {
    let (first, end) = sender_range(sender);
    transaction.delete_name_range(&first, &end)
}

/// Removes, inside `transaction`, every grant of every device of the account `account_id` in
/// every network, and returns how many were there: a deleted contact keeps no write key it gave
/// (ADR 0021 section 2.5.3). A range on the primary key over the names of the account's grants
/// (`records::account_range`), which holds no grant of another account.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn delete_account_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<usize, StoreError> {
    let (first, end) = account_range(account_id);
    transaction.delete_name_range(&first, &end)
}

/// Stores `value` under the grant name `name`, which need not be canonical, with no check, for a
/// test of a row that this module does not write: the generic writers refuse the name. It exists
/// under the `test-support` feature, which only a dev-dependency turns on.
///
/// # Errors
///
/// [`MailboxError::ReceivedGrantMalformed`] for a name outside the prefix of the grants,
/// [`StoreError::BackendFault`].
#[cfg(any(test, feature = "test-support"))]
#[inline(never)]
pub fn plant_row_for_a_test(
    database: &Database,
    name: &str,
    value: &[u8],
) -> Result<(), StoreError> {
    if !name.starts_with(GRANT_PREFIX) {
        return Err(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed));
    }
    RawRecords::put(database, name, value)
}

/// Removes the row under the grant name `name` with no check, as [`plant_row_for_a_test`] writes
/// one; `true` when a row was there.
///
/// # Errors
///
/// As [`plant_row_for_a_test`].
#[cfg(any(test, feature = "test-support"))]
#[inline(never)]
pub fn remove_row_for_a_test(database: &Database, name: &str) -> Result<bool, StoreError> {
    if !name.starts_with(GRANT_PREFIX) {
        return Err(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed));
    }
    RawRecords::delete(database, name)
}

#[cfg(test)]
mod tests;
