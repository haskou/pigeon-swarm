// SPDX-License-Identifier: AGPL-3.0-only
//! `DraftMailboxes::vault` lends the vault of a draft; it is private (E0624).
use pigeon_sdk::linking::DraftMailboxes;

fn probe() {
    let _ = DraftMailboxes::vault;
}

fn main() {}
