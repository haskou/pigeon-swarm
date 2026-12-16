// SPDX-License-Identifier: AGPL-3.0-only
//! The sealed provisionings of the linking fixtures with a payload of the
//! test's own, and the reply blob of a new device. Part of `test_support`
//! (see `super::accounts`).

use std::sync::Arc;

use pigeon_core::{
    account::Account,
    envelope::{Envelope, TEMPORARY_SENDER_CLAIM},
    frame::{FRAME_OVERHEAD_BYTES, FRAME_VERSION},
};
use pigeon_crypto::clock::Clock;
use pigeon_crypto::{
    account::claim::ClaimedPqKeyHash,
    identity_records::{AccountKeys, linking_bundle::temporary::LINKING_NONCE_BYTES},
    session::linking::{initiator::ProvisioningSession, plaintext::ProvisioningPlaintext},
};
use pigeon_platform::clock::ManualClock;

use super::accounts::{Existing, NewDevice};

/// Seals `payload`, whatever it holds, as the provisioning of `existing` to
/// `new`: the frame, the binding, the session and the seed slot (the seed of
/// `existing`) are the real ones; only the payload bytes are the test's, so a
/// test can break one rule of N3 at a time. Returns the blob and the session,
/// in state "one message sent".
pub(crate) fn seal_payload_bytes(
    existing: &Existing,
    new: &NewDevice,
    payload: &[u8],
    clock: &Arc<ManualClock>,
) -> (Vec<u8>, ProvisioningSession) {
    seal_payload_with_binding(existing, new, payload, clock, |_| {})
}

/// As [`seal_payload_bytes`], with the seed slot holding the seed of
/// `seed_of` instead of the seed of `existing`: a sender that puts the seed of
/// another account into its provisioning.
pub(crate) fn seal_payload_with_seed_of(
    existing: &Existing,
    new: &NewDevice,
    payload: &[u8],
    seed_of: &Account,
    clock: &Arc<ManualClock>,
) -> Vec<u8> {
    let own_keys = existing.account.keys().expect("own keys");
    seal_frame_as(existing, own_keys, new, payload, seed_of, clock, |_| {}).0
}

/// As [`seal_payload_bytes`], but `tamper` may change the CB1 binding bytes
/// that go into the frame (the session and its message stay real), so a test
/// can show that a binding which does not verify for the responder is refused.
pub(crate) fn seal_payload_with_binding(
    existing: &Existing,
    new: &NewDevice,
    payload: &[u8],
    clock: &Arc<ManualClock>,
    tamper: impl FnOnce(&mut Vec<u8>),
) -> (Vec<u8>, ProvisioningSession) {
    let own_keys = existing.account.keys().expect("own keys");
    seal_frame_as(
        existing,
        own_keys,
        new,
        payload,
        &existing.account,
        clock,
        tamper,
    )
}

/// As [`seal_payload_bytes`], by a sender whose records name `sender_keys`:
/// the identity key of `existing` with any PQ key. The session's own account
/// and the header claim follow `sender_keys`; the frame carries the records of
/// `existing` as they are, so a test sets them to the records of those keys.
pub(crate) fn seal_payload_as(
    existing: &Existing,
    sender_keys: &AccountKeys,
    new: &NewDevice,
    payload: &[u8],
    clock: &Arc<ManualClock>,
) -> Vec<u8> {
    seal_frame_as(
        existing,
        sender_keys,
        new,
        payload,
        &existing.account,
        clock,
        |_| {},
    )
    .0
}

fn seal_frame_as(
    existing: &Existing,
    own_keys: &AccountKeys,
    new: &NewDevice,
    payload: &[u8],
    seed_of: &Account,
    clock: &Arc<ManualClock>,
    tamper: impl FnOnce(&mut Vec<u8>),
) -> (Vec<u8>, ProvisioningSession) {
    let identity = existing.account.identity().expect("identity");
    let mut session = ProvisioningSession::start(
        &identity,
        own_keys,
        existing.account.device_id(),
        existing.account.registration_id(),
        &new.target(),
        Arc::clone(clock) as Arc<dyn Clock>,
    )
    .expect("session");
    let pending = session
        .bind(existing.device_key(), &existing.verified_list)
        .expect("bind");
    let fixed = FRAME_OVERHEAD_BYTES + existing.identity_doc.len() + existing.device_list.len();
    let mut plaintext = ProvisioningPlaintext::new(fixed + payload.len()).expect("plaintext");
    plaintext
        .extend_from_slice(&[FRAME_VERSION])
        .expect("version");
    let mut binding = pending.binding().as_bytes().to_vec();
    tamper(&mut binding);
    plaintext.extend_from_slice(&binding).expect("binding");
    for record in [&existing.identity_doc, &existing.device_list] {
        let length = u32::try_from(record.len()).expect("record length");
        plaintext
            .extend_from_slice(&length.to_be_bytes())
            .expect("length");
        plaintext.extend_from_slice(record).expect("record");
    }
    plaintext.extend_from_slice(payload).expect("payload");
    seed_of
        .provision_seed_into(&mut plaintext)
        .expect("seed slot");
    let ciphertext = pending.seal(plaintext).expect("sealed");
    let envelope = Envelope {
        sender_identity: *own_keys.identity_public_key(),
        sender_claim: ClaimedPqKeyHash::from_bytes(*own_keys.pq_key_hash().as_bytes()),
        sender_device: existing.account.device_id(),
        ciphertext,
    };
    (envelope.encode(), session)
}

/// A payload as the product writer would write it for `nonce`, a total of
/// `total` grants, no entry in the message and no correspondent. The seed is
/// not in the payload: it has its own slot outside the frame.
pub(crate) fn bare_payload(nonce: &[u8; LINKING_NONCE_BYTES], total: u32) -> Vec<u8> {
    let mut bytes = vec![1];
    bytes.extend_from_slice(nonce);
    bytes.extend_from_slice(&total.to_be_bytes());
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    // The empty accepted correspondents section.
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    bytes
}

/// its temporary identity key, the all-zero claim and device 1 (ADR 0025
/// section 2.8.4, A1).
pub(crate) fn reply_blob(new: &NewDevice, ciphertext: Vec<u8>) -> Vec<u8> {
    reply_blob_claiming(new, TEMPORARY_SENDER_CLAIM, ciphertext)
}

/// As [`reply_blob`], with `claim` in the header instead of the all-zero one:
/// the reply of a sender that breaks the one-header rule of the temporary
/// identity.
pub(crate) fn reply_blob_claiming(
    new: &NewDevice,
    claim: ClaimedPqKeyHash,
    ciphertext: Vec<u8>,
) -> Vec<u8> {
    Envelope {
        sender_identity: *new.identity.identity_public_key(),
        sender_claim: claim,
        sender_device: pigeon_crypto::device::DeviceId::new(
            pigeon_crypto::identity_records::linking_bundle::verified::LINKING_DEVICE_ID,
        )
        .expect("device 1"),
        ciphertext,
    }
    .encode()
}
