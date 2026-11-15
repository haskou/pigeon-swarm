// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the `temporary_identity_*`, `verified_linking_*`,
//! `account_identity_cannot_sign_a_linking_bundle`, `provisioning_*`,
//! `unbound_provisioning_*` and `bound_provisioning_*` fail tests: the types
//! and functions are public and usable with the same imports and calls, so
//! those tests cannot fail because of a typo or a missing import.
use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::linking_bundle::bundle::LinkingBundle;
use pigeon_crypto::identity_records::linking_bundle::error::LinkingBundleError;
use pigeon_crypto::identity_records::linking_bundle::target::VerifiedLinkingTarget;
use pigeon_crypto::identity_records::linking_bundle::temporary::{
    TemporaryIdentity, sign_linking_bundle,
};
use pigeon_crypto::identity_records::linking_bundle::verified::{
    CanonicalLinkingBundle, VerifiedLinkingBundle,
};
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::session::linking::error::ProvisioningError;
use pigeon_crypto::session::linking::initiator::ProvisioningSession;
use pigeon_crypto::session::linking::plaintext::ProvisioningPlaintext;
use pigeon_crypto::session::linking::responder::{BoundProvisioning, UnboundProvisioning};

fn secret_moves_and_borrows(identity: TemporaryIdentity, other: &TemporaryIdentity) {
    let _ = other.temporary_id();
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

fn provisioning_from_a_target(
    own: &IdentityPrivateKey,
    own_keys: &AccountKeys,
    target: &VerifiedLinkingTarget,
    clock: Arc<dyn Clock>,
) -> Result<ProvisioningSession, ProvisioningError> {
    let _ = target.temporary_id();
    ProvisioningSession::start(
        own,
        own_keys,
        DeviceId::new(1).expect("device id"),
        RegistrationId::generate(),
        target,
        clock,
    )
}

fn provisioning_values_move_and_borrow(
    plaintext: ProvisioningPlaintext,
    unbound: &UnboundProvisioning<'_>,
    bound: BoundProvisioning,
) {
    let _ = plaintext.remaining_frame_bytes();
    let _ = unbound.untrusted_frame();
    let _ = bound.frame();
    drop(plaintext);
    drop(bound);
}

fn main() {
    let _ = provisioning_from_a_target;
    let _ = provisioning_values_move_and_borrow;
    let _: fn(&dyn Clock) -> Result<TemporaryIdentity, LinkingBundleError> =
        TemporaryIdentity::generate;
    let _ = secret_moves_and_borrows;
    let _ = witness_chain;
}
