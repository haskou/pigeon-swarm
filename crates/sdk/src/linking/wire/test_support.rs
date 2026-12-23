// SPDX-License-Identifier: AGPL-3.0-only
//! Real devices for the unit tests of the linking: a real seed, account, device
//! key and signed records on the existing device; a real temporary identity and
//! signed bundle on the new device; real libsignal sessions between them. The
//! wire is scripted, the keys and records are not.
//!
//! The devices, the scripted node and the sealing are in `tests/` (`accounts`,
//! `scripted_node`, `sealing`); the helpers below go through `provisioning` and
//! `payload`.

use std::sync::Arc;

use pigeon_core::{
    account::Account,
    linking::payload::{PayloadError as PayloadReadError, ProvisioningPayload, parse_payload},
    registration::FirstRecords,
};
use pigeon_crypto::{
    clock::Clock,
    device_auth::DeviceAuthKey,
    error::RecordError,
    identity_records::{
        RecordSigner,
        device_list::DeviceSet,
        fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList},
        linking_bundle::temporary::LINKING_NONCE_BYTES,
    },
    secret_payload::SecretPayload,
    session::{
        linking::responder::BoundProvisioning,
        send_ready::{R3Outcome, SendReadyConfirmation},
    },
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::identity_records::NetworkId;

use super::payload::CarriedGrant;
use crate::{profile::Profile, test_support::signing};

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

/// The first records of a test account, signed through `crate::test_support::signing`.
fn first_records(
    account: &Account,
    device_key: &DeviceAuthKey,
    networks: Vec<NetworkId>,
    clock: &dyn Clock,
) -> FirstRecords {
    signing::first_records(account, device_key, networks, clock).expect("records")
}

/// A `DeviceList` of the account at `version`, signed through `crate::test_support::signing`.
fn signed_device_list(account: &Account, version: u64, devices: &DeviceSet) -> Vec<u8> {
    let identity = account.identity().expect("identity");
    let identity_pq = account.identity_pq().expect("identity pq");
    signing::device_list(
        &RecordSigner::new(&identity, &identity_pq).unwrap(),
        version,
        devices,
    )
    .expect("signed")
}

/// A real profile of the account of `seed_text`, with Argon2id at its production
/// cost inside the slot of the memory budget.
fn open_profile(seed_text: &[u8; 64]) -> (tempfile::TempDir, Profile) {
    let directory = tempfile::tempdir().expect("profile directory");
    let profile = Profile::open_or_create(
        &directory.path().join(PROFILE_FILE),
        PROFILE_PASSWORD.as_bytes(),
        seed_text,
    )
    .expect("profile");
    (directory, profile)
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
    provision_with_correspondents(existing, new, nonce, grants, Vec::new(), clock)
}

/// As [`provision`], with the accepted `correspondents` the plan carries as far
/// as they fit.
pub(in crate::linking) fn provision_with_correspondents(
    existing: &Existing,
    new: &NewDevice,
    nonce: &[u8; LINKING_NONCE_BYTES],
    grants: Vec<CarriedGrant>,
    correspondents: Vec<[u8; 32]>,
    clock: &Arc<ManualClock>,
) -> (super::provisioning::Sealed, BoundProvisioning) {
    let sealed = seal_only(existing, new, nonce, grants, correspondents, clock);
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
    grants: Vec<CarriedGrant>,
    correspondents: Vec<[u8; 32]>,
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
    let sealed = seal_only(existing, new, &nonce, grants, Vec::new(), clock);
    crate::linking::new_device_side::judge_blob(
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
) -> Result<ProvisioningPayload<'_>, PayloadReadError> {
    parse_payload(payload_of(bound.frame()), bound.initiator().account_id())
}

/// The payload a new device reads from a real sealed provisioning of the grants
/// `grants_of` lists from the profile of the existing device, for a test
/// outside `linking`: the bytes that crossed the session. A received grant is a
/// sealed row of the profile that listed it, so the profile that lists the
/// grants is the one that seals them.
pub(crate) fn provisioned_payload(
    grants_of: impl FnOnce(&Profile) -> Vec<CarriedGrant>,
) -> Vec<u8> {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let grants = grants_of(existing.profile());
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
        &super::provisioning::SealingDevice {
            own: &existing.own(),
            profile: existing.profile(),
        },
        &new.target(),
        nonce,
        grants,
        Vec::new(),
        Arc::clone(clock) as Arc<dyn Clock>,
        listed,
    )
    .expect("sealed")
}

/// R3 of the linking reply on `served`, the lists that the nodes of one
/// rotation returned (every node asked), for the provisioning `bound` that
/// `existing` sent: the decision of `pigeon-crypto` against the list the frame
/// carries.
pub(in crate::linking) fn decide_reply_on(
    bound: &BoundProvisioning,
    existing: &Existing,
    served: &[&[u8]],
) -> Result<R3Outcome, RecordError> {
    let account = existing.doc.keys().account_id();
    let lists = served
        .iter()
        .map(|bytes| FetchedDeviceList::for_tests(account, bytes.to_vec()))
        .collect();
    let answers = FetchedAnswers::for_tests(account, lists, AskedNodes::Every)?;
    bound.decide_reply(&answers, &existing.device_list, existing.doc.keys())
}

/// The confirmation of R3 for `bound`, when the one node asked serves the list
/// that the provisioning carried.
pub(in crate::linking) fn confirmation_of(
    bound: &BoundProvisioning,
    existing: &Existing,
) -> SendReadyConfirmation {
    match decide_reply_on(bound, existing, &[&existing.device_list]) {
        Ok(R3Outcome::Confirmed(confirmation)) => confirmation,
        other => panic!("the carried list confirms the initiator: {other:?}"),
    }
}

/// Seals `payload` as the one reply on `bound`, after R3 on the carried list.
pub(crate) fn seal_after_r3(
    bound: &mut BoundProvisioning,
    existing: &Existing,
    payload: &SecretPayload,
) -> Vec<u8> {
    let confirmation = confirmation_of(bound, existing);
    bound
        .seal_confirmed_reply(confirmation, payload)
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
    let ciphertext = seal_after_r3(&mut bound, &existing, payload);
    sealed
        .session
        .open_reply(&ciphertext)
        .expect("opens")
        .to_vec()
}
