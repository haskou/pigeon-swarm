// SPDX-License-Identifier: AGPL-3.0-only
//! `DraftMailboxes::new` takes a vault; it is private (E0624).
use pigeon_sdk::linking::DraftMailboxes;

fn probe() {
    let _ = DraftMailboxes::new;
}

fn main() {}
