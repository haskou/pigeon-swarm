// SPDX-License-Identifier: AGPL-3.0-only
//! What the outbox holds for one account that is not finished, read from the rows after a send or
//! a resend: for each device address the queued copies and the kept texts, and each copy a node
//! took that awaits its acknowledgement with the time it was taken and the time it is due.
//!
//! Read only: a row that is not canonical is left for the pass that deletes it. The queued and the
//! kept rows are counted by their canonical name alone, so no blob is loaded; an awaiting record
//! counts only when its name and its value are both canonical, but for the form of the key
//! of its session state, which this read does not give out and does not check.

use std::collections::BTreeMap;

use pigeon_core::outbox::timing::AckWait;
use pigeon_crypto::account::AccountId;

use super::names::{NameRange, canonical_awaiting, pending_identity, queued_identity};
use crate::database::{Database, RawRecords};
use crate::error::StoreError;

/// The copies and kept texts of one device address that no node took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressCopies {
    /// The address text, as `SessionRecordAddress::as_str` writes it: a key to compare with the
    /// addresses of the caller, never a send target.
    pub address: String,
    /// How many queued copies and kept texts the address holds; at least 1.
    pub copies: usize,
}

/// One copy a node took that awaits its acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwaitingCopyRow {
    /// The address text, as for [`AddressCopies`].
    pub address: String,
    /// The id bytes of the network the copy was sent in.
    pub network: Vec<u8>,
    /// When a node took the copy and when it is due.
    pub wait: AckWait,
}

/// What an account still holds in the outbox, read by [`left_of_account`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountLeft {
    /// The addresses that hold queued copies or kept texts, in address order.
    pub to_send: Vec<AddressCopies>,
    /// The copies that await their acknowledgement, in name order.
    pub awaiting: Vec<AwaitingCopyRow>,
}

/// Reads what `account` still holds in the outbox: the queued copies and the kept texts of each
/// of its device addresses, and its copies awaiting an acknowledgement.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn left_of_account(
    database: &Database,
    account: &AccountId,
) -> Result<AccountLeft, StoreError> {
    let mut per_address: BTreeMap<String, usize> = BTreeMap::new();
    let queued = NameRange::queued_account(account);
    for name in database.names_with_prefix(&queued.first)? {
        if let Some(identity) = queued_identity(&name) {
            *per_address.entry(identity.address).or_default() += 1;
        }
    }
    let pending = NameRange::pending_account(account);
    for name in database.names_with_prefix(&pending.first)? {
        if let Some(identity) = pending_identity(&name) {
            *per_address.entry(identity.address).or_default() += 1;
        }
    }
    let waiting = NameRange::awaiting_of_account(account);
    let awaiting = database
        .read_name_range(&waiting.first, &waiting.end)?
        .into_iter()
        .filter_map(|(name, value)| canonical_awaiting(&name, &value))
        .map(|(identity, record)| AwaitingCopyRow {
            address: identity.address,
            network: record.network().to_vec(),
            wait: record.wait(),
        })
        .collect();
    Ok(AccountLeft {
        to_send: per_address
            .into_iter()
            .map(|(address, copies)| AddressCopies { address, copies })
            .collect(),
        awaiting,
    })
}

#[cfg(test)]
mod tests;
