// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the `temporary_identity_*`, `verified_linking_*` and
//! `account_identity_cannot_sign_a_linking_bundle` fail tests: the types and
//! functions are public and usable with the same imports and calls, so those
//! tests cannot fail because of a typo or a missing import.
use pigeon_crypto::clock::Clock;
use pigeon_crypto::identity_records::linking_bundle::bundle::LinkingBundle;
use pigeon_crypto::identity_records::linking_bundle::error::LinkingBundleError;
use pigeon_crypto::identity_records::linking_bundle::target::VerifiedLinkingTarget;
use pigeon_crypto::identity_records::linking_bundle::temporary::{
    TemporaryIdentity, sign_linking_bundle,
};
use pigeon_crypto::identity_records::linking_bundle::verified::{
    CanonicalLinkingBundle, VerifiedLinkingBundle,
};

fn secret_moves_and_borrows(identity: TemporaryIdentity, other: &TemporaryIdentity) {
    let _ = other.account_id();
    let _ = other.registration_id();
    let _: Result<VerifiedLinkingBundle, LinkingBundleError> = sign_linking_bundle(other, 0);
    drop(identity);
}

fn witness_chain(bytes: &[u8]) -> Result<VerifiedLinkingTarget, LinkingBundleError> {
    let parsed: LinkingBundle = LinkingBundle::parse(bytes)?;
    let canonical: CanonicalLinkingBundle = parsed.check_keys()?;
    let verified: VerifiedLinkingBundle = canonical.verify()?;
    VerifiedLinkingTarget::from_verified_bundle(&verified)
}

fn main() {
    let _: fn(&dyn Clock) -> Result<TemporaryIdentity, LinkingBundleError> =
        TemporaryIdentity::generate;
    let _ = secret_moves_and_borrows;
    let _ = witness_chain;
}
