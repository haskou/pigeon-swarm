// SPDX-License-Identifier: AGPL-3.0-only
//! Real devices for the unit tests of the linking: a real seed, account, device
//! key and signed records on the existing device; a real temporary identity and
//! signed bundle on the new device; real libsignal sessions between them. The
//! wire is scripted, the keys and records are not.
//!
//! The fixtures that need only the public API of the crate are in `tests/`
//! (`accounts`, `scripted_node`, `sealing`) and are one source with the
//! integration tests: `tests/it/linking_new_device/scripted.rs` compiles the
//! same files. What differs between the two builds is in two places, both named
//! by the shared files as `super::sdk` (the crate's own public paths) and
//! `super::seam` (the signers and the profile cost the library tests reach
//! through `test_signing` and the integration tests through `tests/support`).
//! The helpers below need `provisioning` and `payload`, which the integration
//! tests cannot name, so they stay here.

use std::sync::Arc;

use pigeon_crypto::{
    clock::Clock, identity_records::linking_bundle::temporary::LINKING_NONCE_BYTES,
    secret_payload::SecretPayload, session::linking::responder::BoundProvisioning,
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::identity_records::NetworkId;

use super::payload::CarriedGrant;

/// The public paths of this crate, as the shared fixtures name them: the same
/// text compiles in the library (here) and in an integration test.
use crate as sdk;

#[path = "tests/accounts.rs"]
mod accounts;
#[path = "tests/scripted_node.rs"]
mod scripted_node;
#[path = "tests/sealing.rs"]
mod sealing;

pub(crate) use self::{accounts::*, scripted_node::*, sealing::*};

/// The password and the file name of the profile of an [`Existing`] device.
pub(crate) const PROFILE_PASSWORD: &str = "linking unit test profile password";
pub(crate) const PROFILE_FILE: &str = "profile.db";

/// What the shared fixtures take from their host.
mod seam {
    use pigeon_core::{account::Account, registration::FirstRecords};
    use pigeon_crypto::{
        clock::Clock,
        device_auth::DeviceAuthKey,
        identity_records::{RecordSigner, device_list::DeviceSet},
    };
    use pigeon_proto::identity_records::NetworkId;

    /// The first records of a test account, signed through `test_signing`.
    pub(in crate::linking) fn first_records(
        account: &Account,
        device_key: &DeviceAuthKey,
        networks: Vec<NetworkId>,
        clock: &dyn Clock,
    ) -> FirstRecords {
        crate::test_signing::first_records(account, device_key, networks, clock).expect("records")
    }

    /// A `DeviceList` of the account at `version`, signed through `test_signing`.
    pub(in crate::linking) fn signed_device_list(
        account: &Account,
        version: u64,
        devices: &DeviceSet,
    ) -> Vec<u8> {
        let identity = account.identity().expect("identity");
        let identity_pq = account.identity_pq().expect("identity pq");
        crate::test_signing::device_list(
            &RecordSigner::new(&identity, &identity_pq).unwrap(),
            version,
            devices,
        )
        .expect("signed")
    }

    /// A real profile of the account of `seed_text`, with Argon2id at its production
    /// cost inside the slot of the memory budget.
    pub(in crate::linking) fn open_profile(
        seed_text: &[u8; 64],
    ) -> (tempfile::TempDir, crate::profile::Profile) {
        let directory = tempfile::tempdir().expect("profile directory");
        let profile = crate::profile::Profile::open_or_create(
            &directory.path().join(super::PROFILE_FILE),
            super::PROFILE_PASSWORD.as_bytes(),
            seed_text,
        )
        .expect("profile");
        (directory, profile)
    }
}

/// Provisions `new` from `existing` with `grants`, the way `send` does, and
/// returns the blob and the bound provisioning at the new device.
pub(in crate::linking) fn provision(
    existing: &Existing,
    new: &NewDevice,
    nonce: &[u8; LINKING_NONCE_BYTES],
    grants: Vec<CarriedGrant>,
    clock: &Arc<ManualClock>,
) -> (super::provisioning::Sealed, BoundProvisioning) {
    provision_with_correspondents(existing, new, nonce, (grants, Vec::new()), clock)
}

/// As [`provision`], with the accepted `correspondents` the plan carries as far
/// as they fit.
pub(in crate::linking) fn provision_with_correspondents(
    existing: &Existing,
    new: &NewDevice,
    nonce: &[u8; LINKING_NONCE_BYTES],
    (grants, correspondents): (Vec<CarriedGrant>, Vec<[u8; 32]>),
    clock: &Arc<ManualClock>,
) -> (super::provisioning::Sealed, BoundProvisioning) {
    let sealed = seal_only(existing, new, nonce, (grants, correspondents), clock);
    let bound = new.receive(existing, &sealed.blob, Arc::clone(clock) as Arc<dyn Clock>);
    (sealed, bound)
}

/// As [`provision_with_correspondents`], without binding the blob at the new
/// device: a test that hands the blob to the code under test needs it unopened,
/// because the temporary identity refuses a provisioning it already bound
/// (ADR 0011 section 2.6, "Replay and delivery order"; ADR 0025).
pub(in crate::linking) fn seal_only(
    existing: &Existing,
    new: &NewDevice,
    nonce: &[u8; LINKING_NONCE_BYTES],
    (grants, correspondents): (Vec<CarriedGrant>, Vec<[u8; 32]>),
    clock: &Arc<ManualClock>,
) -> super::provisioning::Sealed {
    super::provisioning::seal_provisioning(
        &existing.own(),
        existing.profile(),
        &new.target(),
        nonce,
        grants,
        correspondents,
        Arc::clone(clock) as Arc<dyn Clock>,
    )
    .expect("sealed")
}

/// The provisioning of `existing` to `new` as the new device accepts it after
/// N1 to N5, owned: what a linking holds in its accepted stage, for a test that
/// seals a reply or reads the carried records without a linking around it.
/// It carries `grants` and no correspondent.
pub(in crate::linking) fn accepted_provisioning(
    existing: &Existing,
    new: &NewDevice,
    grants: Vec<CarriedGrant>,
    clock: &Arc<ManualClock>,
) -> crate::linking::AcceptedProvisioning {
    let nonce = new.identity.with_nonce(|nonce| *nonce);
    let sealed = seal_only(existing, new, &nonce, (grants, Vec::new()), clock);
    crate::linking::judge_blob(
        &new.identity,
        &(Arc::clone(clock) as Arc<dyn Clock>),
        &sealed.blob,
    )
    .expect("the provisioning passes N1 to N5")
}

/// The strict reader on the payload of `bound`, for the account that sent it
/// (the account of the initiator the binding verified for, as N2 knows it).
pub(in crate::linking) fn parse_bound(
    bound: &BoundProvisioning,
) -> Result<super::payload::ProvisioningPayload<'_>, super::payload::PayloadError> {
    super::payload::parse_payload(payload_of(bound.frame()), bound.initiator().account_id())
}

/// The payload a new device reads from a real sealed provisioning of `grants`,
/// for a test outside `linking`: the bytes that crossed the session.
pub(crate) fn provisioned_payload(grants: Vec<CarriedGrant>) -> Vec<u8> {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), 0);
    let (_sealed, bound) = provision(&existing, &new, &[5; LINKING_NONCE_BYTES], grants, &clock);
    payload_of(bound.frame()).to_vec()
}

/// Seals as a sender that does not filter its grants by the networks of its
/// `IdentityDoc` would, or that sends a record the product would not (the
/// product path is [`provision`]): `listed` are the networks the plan keeps,
/// whatever the own `IdentityDoc` lists.
pub(in crate::linking) fn provision_unchecked(
    existing: &Existing,
    new: &NewDevice,
    nonce: &[u8; LINKING_NONCE_BYTES],
    grants: Vec<CarriedGrant>,
    listed: &[NetworkId],
    clock: &Arc<ManualClock>,
) -> super::provisioning::Sealed {
    super::provisioning::seal_for_networks_unchecked(
        (&existing.own(), existing.profile()),
        &new.target(),
        nonce,
        grants,
        Vec::new(),
        Arc::clone(clock) as Arc<dyn Clock>,
        listed,
    )
    .expect("sealed")
}

/// What `payload` becomes after one reply sealed by a real new device and
/// opened by a real existing device on a real provisioning session.
pub(in crate::linking) fn through_a_session(
    payload: &SecretPayload,
    clock: &Arc<ManualClock>,
) -> Vec<u8> {
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), millis_now(clock.as_ref()));
    let (mut sealed, mut bound) =
        provision(&existing, &new, &[1; LINKING_NONCE_BYTES], vec![], clock);
    let ciphertext = bound
        .seal_reply(&existing.verified_list, payload)
        .expect("sealed");
    sealed
        .session
        .open_reply(&ciphertext)
        .expect("opens")
        .to_vec()
}
