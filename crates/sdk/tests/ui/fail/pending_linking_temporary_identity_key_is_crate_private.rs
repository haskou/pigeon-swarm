// SPDX-License-Identifier: AGPL-3.0-only
//! `PendingLinking::temporary_identity_key` lends the key of the session; it is private (E0624).
use pigeon_sdk::linking::PendingLinking;

fn probe() {
    let _ = PendingLinking::temporary_identity_key;
}

fn main() {}
