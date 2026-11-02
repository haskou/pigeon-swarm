// SPDX-License-Identifier: AGPL-3.0-only
//! The token of the R3 confirmation of a bound session cannot be made by hand:
//! its field is private, and only the `DeviceList` fetch of the send makes one,
//! so the list that came with a first message cannot confirm a session (ADR 0011
//! section 2.6 R3; card PS-491, SL-RULE483 F2).
use pigeon_sdk::profile::FetchedDeviceList;

fn probe(first_message_list: Vec<u8>) {
    let _ = FetchedDeviceList {
        bytes: first_message_list,
    };
}

fn main() {}
