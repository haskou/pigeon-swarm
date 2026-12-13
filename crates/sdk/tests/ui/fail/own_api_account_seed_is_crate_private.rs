// SPDX-License-Identifier: AGPL-3.0-only
//! The seed of a core account is crate-private to `pigeon-core` (E0624): a
//! crate above it never holds the `&Seed` of an account. The one exit of the
//! seed, the provisioning of a new device, is `Account::provision_seed_into`,
//! which writes it straight into the secret plaintext that only leaves sealed.
use pigeon_core::account::Account;
use pigeon_crypto::seed::Seed;

fn lend(account: &Account) -> &Seed {
    account.seed()
}

fn main() {
    let _ = lend;
}
