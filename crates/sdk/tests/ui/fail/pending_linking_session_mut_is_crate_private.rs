// SPDX-License-Identifier: AGPL-3.0-only
//! `PendingLinking::session_mut` lends the session of the linking; it is private (E0624).
use pigeon_sdk::linking::PendingLinking;

fn probe() {
    let _ = PendingLinking::session_mut;
}

fn main() {}
