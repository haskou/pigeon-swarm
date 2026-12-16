// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the `directory_charter_*` cases: the seam crate mints a
//! charter with the one constant constructor and hands it to the constructor of
//! a fetched list, whose last argument is `&DirectoryCharter` (ADR 0011
//! section 2.6.5). The constructor is only named, never run.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::fetched::FetchedDeviceList;
use pigeon_directory_charter::DirectoryCharter;

const CHARTER: DirectoryCharter = DirectoryCharter::mint();

fn fetched(account_id: &AccountId, bytes: Vec<u8>) -> FetchedDeviceList {
    FetchedDeviceList::from_node(account_id, bytes, &CHARTER)
}

fn main() {
    let _ = fetched;
}
