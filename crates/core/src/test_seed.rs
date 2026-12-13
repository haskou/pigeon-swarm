// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of `pigeon-core` read a seed from text (ADR 0001 section 2.5.1): a
//! test calls [`from_provisioning`] for a seed of its own constant or created bytes.

use pigeon_crypto::{error::SeedError, seed::Seed};

/// The seed of the 64 canonical characters `bytes`, as the product parser reads it.
///
/// # Errors
/// As `Seed::from_provisioning`: the length or alphabet is not the canonical one.
pub(crate) fn from_provisioning(bytes: &[u8]) -> Result<Seed, SeedError> {
    Seed::from_provisioning(bytes)
}
