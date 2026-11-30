// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of the SDK parse a seed from text and read the seed of a core
//! account, which `crates/sdk/clippy.toml` bans (ADR 0001 section 2.5): a test calls
//! [`from_provisioning`] for a seed of its own constant or of the bytes a created profile gave
//! it, and [`account_seed`] for the seed a core account holds, so the reviewed `#[expect]` sites
//! stay one per entry; [`stored_seed`] and [`accepted_seed`] do the same for the seed a profile
//! keeps and the seed a new device accepted. Each `#[expect]` here is also the negative control of
//! its `clippy.toml` entry: an entry that stops firing leaves the expectation unfulfilled, which
//! fails `clippy -D warnings`.
//!
//! The fixed seeds of a test come from `pigeon_crypto::mothers`; this module also holds the
//! device id, the password of a profile and the password of a drafted device that the tests share.

use pigeon_core::account::Account;
use pigeon_crypto::{device::DeviceId, error::SeedError, seed::Seed};

use crate::{
    linking::AcceptedProvisioning,
    profile::{Profile, ProfileError},
};

/// The password of the profiles of the tests that do not name their own.
pub(crate) const PASSWORD: &str = "correct horse battery staple";

/// The password a drafted new device protects its profile with.
pub(crate) const NEW_DEVICE_PASSWORD: &str = "a password for the new device";

/// The device id `value`, which the tests take in the range of a device id.
pub(crate) fn device_id(value: u8) -> DeviceId {
    DeviceId::new(value).expect("a test device id is in the device id range")
}

/// The text of a mother provisioning payload (`pigeon_crypto::mothers`), for the
/// entries that take a seed as a string.
pub(crate) const fn mother_text(provisioning: &'static [u8; 64]) -> &'static str {
    match std::str::from_utf8(provisioning) {
        Ok(text) => text,
        Err(_) => panic!("a mother provisioning payload is ASCII"),
    }
}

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
