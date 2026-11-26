// SPDX-License-Identifier: AGPL-3.0-only
//! A `VerifiedOwnList` has private fields: only
//! `VerifiedOwnList::verify` builds one, from bytes that verified.
use pigeon_core::own_list::VerifiedOwnList;
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;

fn probe(list: VerifiedDeviceList) {
    let _ = VerifiedOwnList {
        bytes: Vec::new(),
        list,
    };
}

fn main() {}
