// SPDX-License-Identifier: AGPL-3.0-only
//! The handle cannot be built by hand: its field is private (E0451). The probe
//! names a core account on purpose, to show that even one in hand cannot be
//! put in.
use pigeon_core::account::Account;
use pigeon_sdk::DeviceAccount;

fn probe(account: Account) -> DeviceAccount {
    DeviceAccount { account }
}

fn main() {}
