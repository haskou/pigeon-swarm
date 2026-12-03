// SPDX-License-Identifier: AGPL-3.0-only
//! `PendingLinking::authorized_for` names the account of the confirmation; it is private (E0624).
use pigeon_sdk::linking::PendingLinking;

fn probe() {
    let _ = PendingLinking::authorized_for;
}

fn main() {}
