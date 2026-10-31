// SPDX-License-Identifier: AGPL-3.0-only
//! The witness of account creation cannot be made by hand: its field is
//! private, and only account creation makes one. The keep that writes the
//! baseline of the observed set, and exempts the own key, asks for it (ADR 0027
//! sections 2.3 and 2.6, card PS-804).
use pigeon_sdk::AccountCreation;

fn probe() {
    let _ = AccountCreation(());
}

fn main() {}
