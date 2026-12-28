// SPDX-License-Identifier: AGPL-3.0-only
//! The entry to a private network is made by the profile, with a signer of its device: another
//! crate names the public network or none, for it cannot fill in the signer.
use pigeon_sdk::port::NetworkEntry;

fn entry_without_a_signer() -> NetworkEntry<'static> {
    NetworkEntry { private: None }
}

fn main() {}
