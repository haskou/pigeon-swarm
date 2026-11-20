// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the received grants tests share: sender addresses, record names and fresh mailbox ids.

use crate::mailbox_common::{hex, mailbox_key};
use pigeon_crypto::local_protection::RootKey;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_store::received_grants::SenderDeviceAddress;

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
