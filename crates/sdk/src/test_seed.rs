// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of the SDK parse a seed from text and read the seed of a core
//! account, which `crates/sdk/clippy.toml` bans (ADR 0001 section 2.5): a test calls
//! [`from_provisioning`] for a seed of its own constant or of the bytes a created profile gave
//! it, and [`account_seed`] for the seed a core account holds, so the reviewed `#[expect]` sites
//! stay one per entry; [`stored_seed`] and [`accepted_seed`] do the same for the seed a profile keeps and the seed a new device accepted. The product parses and reads through its own reviewed sites (see
//! `profile::open`, `profile::create`, `linking::wire::provisioning`). Each `#[expect]` here is also
//! the negative control of its `clippy.toml` entry: an entry that stops firing leaves the
//! expectation unfulfilled, which fails `clippy -D warnings`.

use pigeon_core::account::Account;
use pigeon_crypto::{error::SeedError, seed::Seed};

use crate::{
    linking::AcceptedProvisioning,
    profile::{Profile, ProfileError},
};

/// The seed of the 64 canonical characters `bytes`, as the product parser reads it.
///
/// # Errors
/// As `Seed::from_provisioning`: the length or alphabet is not the canonical one.
pub(crate) fn from_provisioning(bytes: &[u8]) -> Result<Seed, SeedError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0001 section 2.5): the one test parse of a seed in pigeon-sdk, over bytes the test passes"
    )]
    let parsed = Seed::from_provisioning(bytes);
    parsed
}

/// The seed `account` holds, borrowed, as `Account::seed` lends it.
pub(crate) fn account_seed(account: &Account) -> &Seed {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0001 section 2.5 exit A1): the one test read of the seed of a core account in pigeon-sdk"
    )]
    let seed = account.seed();
    seed
}

/// The seed `profile` keeps, as `Profile::stored_seed` opens it.
///
/// # Errors
/// As `Profile::stored_seed`.
pub(crate) fn stored_seed(profile: &Profile) -> Result<Seed, ProfileError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0001 section 2.5 exit A1): the one test open of the stored seed of a profile in pigeon-sdk"
    )]
    let seed = profile.stored_seed();
    seed
}

/// The seed `accepted` carries, borrowed, as `AcceptedProvisioning::seed` lends it.
pub(crate) fn accepted_seed(accepted: &AcceptedProvisioning) -> &Seed {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0001 section 2.5 exit A1): the one test read of the seed of an accepted provisioning in pigeon-sdk"
    )]
    let seed = accepted.seed();
    seed
}
