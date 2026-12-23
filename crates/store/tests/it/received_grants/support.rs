// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the received grants tests share: sender addresses, record names and fresh mailbox ids.

use crate::mailbox_common::{hex, mailbox_key};
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::write_grant::ReceivedWriteGrant;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_store::database::{Database, Transaction};
use pigeon_store::error::StoreError;
use pigeon_store::received_grants::{self, GrantOutcome, SenderDeviceAddress};

pub(crate) fn sender(account_digit: char, device_digit: char) -> SenderDeviceAddress {
    let address = format!(
        "{}.{}",
        account_digit.to_string().repeat(64),
        device_digit.to_string().repeat(64)
    );
    SenderDeviceAddress::parse(&address).unwrap()
}

pub(crate) fn record_name(sender: &SenderDeviceAddress, network_bytes: &[u8]) -> String {
    format!("grant.v1.{}.{}", sender.as_str(), hex(network_bytes))
}

pub(crate) fn fresh_mailbox_id(root_key: &RootKey) -> MailboxId {
    mailbox_key(root_key).public_key().unwrap().mailbox_id()
}

/// `received_grants::store` where every address is a node of its own.
pub(super) fn store(
    database: &Database,
    root_key: &RootKey,
    sender: &SenderDeviceAddress,
    grant: &ReceivedWriteGrant,
) -> Result<GrantOutcome, StoreError> {
    received_grants::store(database, root_key, sender, grant, &|_, _| false)
}

/// As [`store`], inside `transaction`.
pub(super) fn store_in(
    transaction: &Transaction<'_>,
    root_key: &RootKey,
    sender: &SenderDeviceAddress,
    grant: &ReceivedWriteGrant,
) -> Result<GrantOutcome, StoreError> {
    received_grants::store_in(transaction, root_key, sender, grant, &|_, _| false)
}
