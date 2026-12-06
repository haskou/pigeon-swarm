// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the integration tests of the adapters parse a seed from text, which
//! the member `clippy.toml` bans (ADR 0001 section 2.5): a test calls [`from_provisioning`] for
//! the seed text a created identity displayed or a constant of its own, so the reviewed
//! `#[expect]` site stays one. The product parses through its own reviewed sites. The `#[expect]`
//! here is also the negative control of its `clippy.toml` entry: an entry that stops firing
//! leaves the expectation unfulfilled, which fails `clippy -D warnings`.

use pigeon_crypto::{error::SeedError, seed::Seed};

/// The seed of the 64 canonical characters `bytes`, as the product parser reads it.
///
/// # Errors
/// As `Seed::from_provisioning`: the length or alphabet is not the canonical one.
pub fn from_provisioning(bytes: &[u8]) -> Result<Seed, SeedError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0001 section 2.5): the one parse of a seed in the integration tests of pigeon-libp2p-client, over bytes the test passes"
    )]
    let parsed = Seed::from_provisioning(bytes);
    parsed
}
