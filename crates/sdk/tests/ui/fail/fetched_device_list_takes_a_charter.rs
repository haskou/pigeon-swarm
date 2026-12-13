// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes of a fetched `DeviceList` become the input of the R3 decision
//! only through `FetchedDeviceList::from_node`, which takes the directory
//! charter (ADR 0011 section 2.6.5): a call with the account and the bytes but
//! no charter does not compile (E0061), so the list that came with a first
//! message cannot stand in for the fetch.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::fetched::FetchedDeviceList;

fn forge(account_id: &AccountId, first_message_list: Vec<u8>) {
    let _ = FetchedDeviceList::from_node(account_id, first_message_list);
}

fn main() {
    let _ = forge;
}
