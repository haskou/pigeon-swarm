// SPDX-License-Identifier: AGPL-3.0-only
//! `PendingLinking::take_overflow_grants` hands out carried grants; it is private (E0624).
use pigeon_sdk::linking::PendingLinking;

fn probe() {
    let _ = PendingLinking::take_overflow_grants;
}

fn main() {}
