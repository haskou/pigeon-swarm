// SPDX-License-Identifier: AGPL-3.0-only
//! E0308: no `impl From<Account> for DeviceAccount`, so only the blanket `From<T> for T` applies and a core account is a type mismatch; adding the impl turns this red.
//! The probe names a core account on purpose.
use pigeon_core::account::Account;
use pigeon_sdk::DeviceAccount;

fn probe(account: Account) -> DeviceAccount {
    DeviceAccount::from(account)
}

fn main() {}
