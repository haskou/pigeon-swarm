// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of `pigeon-core` parse a seed from text and read the seed of an
//! account, which `crates/core/clippy.toml` bans (ADR 0001 section 2.5): a test calls
//! [`from_provisioning`] for a seed of its own constant or created bytes and [`borrowed_seed`]
//! for the seed an account holds, so the reviewed `#[expect]` sites stay one per entry. The
//! product parses through its own reviewed site (`Account::from_seed_bytes`). Each `#[expect]`
//! here is also the negative control of its `clippy.toml` entry: an entry that stops firing leaves
//! the expectation unfulfilled, which fails `clippy -D warnings`.

use pigeon_crypto::{error::SeedError, seed::Seed};

use crate::account::Account;

/// The seed of the 64 canonical characters `bytes`, as the product parser reads it.
///
/// # Errors
/// As `Seed::from_provisioning`: the length or alphabet is not the canonical one.
pub(crate) fn from_provisioning(bytes: &[u8]) -> Result<Seed, SeedError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0001 section 2.5): the one test parse of a seed in pigeon-core, over bytes the test passes"
    )]
    let parsed = Seed::from_provisioning(bytes);
    parsed
}

/// The seed `account` holds, borrowed, as `Account::seed` lends it.
pub(crate) fn borrowed_seed(account: &Account) -> &Seed {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0001 section 2.5 exit A1): the one test read of the seed of a core account"
    )]
    let seed = account.seed();
    seed
}

/// `Account::seed` as a function value: its type ties the returned seed to the borrow of the
/// account, so an owned `Seed` or one with a longer life would not coerce to it.
pub(crate) fn seed_accessor() -> for<'a> fn(&'a Account) -> &'a Seed {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0001 section 2.5 exit A1): the signature check of `Account::seed`, which names it as a value"
    )]
    let accessor: for<'a> fn(&'a Account) -> &'a Seed = Account::seed;
    accessor
}
