// SPDX-License-Identifier: AGPL-3.0-only
//! A `SendReadyConfirmation` is not converted from a verified list or any
//! other value (E0277): the list that came with a first message cannot confirm
//! its own sender.
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_crypto::session::send_ready::SendReadyConfirmation;

fn forge(first_message_list: VerifiedDeviceList) -> SendReadyConfirmation {
    first_message_list.into()
}

fn main() {
    let _ = forge;
}
