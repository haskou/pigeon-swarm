// SPDX-License-Identifier: AGPL-3.0-only
//! The crate-private maker of the handle is not callable from outside (E0624).
//! The probe names a core account on purpose.
use pigeon_core::account::Account;
use pigeon_sdk::DeviceAccount;

fn probe(account: Account) -> DeviceAccount {
    DeviceAccount::of(account)
}

fn main() {}
