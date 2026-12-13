// SPDX-License-Identifier: AGPL-3.0-only
//! The seed of a received provisioning comes out of this crate only (ADR 0001
//! section 2.5.1; ADR 0025 section 2.8.3, N5): it sits in the seed slot at the
//! end of the plaintext, outside the frame, and `BoundProvisioning::take_seed`
//! reads it strictly (no case folding, no separators), checks that the seed is
//! the sender's (its `AccountId` is the account of the bound initiator, which
//! covers the identity key libsignal authenticated and the ML-DSA key hash),
//! and wipes the 64 bytes in the plaintext. It is the mirror of
//! `Seed::provision_into` on the existing device. Real sessions, no doubles.

use super::error::ProvisioningError;
use super::initiator::ProvisioningSession;
use super::plaintext::{
    PROVISIONING_PADDING_HEADER_BYTES, PROVISIONING_PLAINTEXT_BYTES, ProvisioningPlaintext,
};
use super::responder::BoundProvisioning;
use super::tests::{BINDING_BYTES, Invitation, binding_of, invitation, open, receive, start};
use crate::seed::Seed;
use crate::session::fixture::{Party, SEED_A, SEED_B};

/// The canonical seed length (ADR 0001 section 2.1).
const SEED_LEN: usize = 64;

/// Frame bytes after the binding, so the frame is more than the binding.
const TAIL: &[u8] = b"the payload goes on";

/// Binds and seals a provisioning of `existing` whose frame is the binding
/// then [`TAIL`], with `write` run on the plaintext before the seal.
fn seal_with(
    existing: &Party,
    session: &mut ProvisioningSession,
    write: impl FnOnce(&mut ProvisioningPlaintext),
) -> Vec<u8> {
    let pending = session
        .bind(&existing.device_key, &existing.list)
        .expect("binding");
    let mut plaintext = ProvisioningPlaintext::new(BINDING_BYTES + TAIL.len()).expect("fits");
    plaintext
        .extend_from_slice(pending.binding().as_bytes())
        .expect("room");
    plaintext.extend_from_slice(TAIL).expect("room");
    write(&mut plaintext);
    pending.seal(plaintext).expect("sealed")
}

/// A provisioning of the account of [`SEED_A`] carrying `seed`, written by
/// the seed's provisioning exit, opened but not yet bound at the new device.
fn sealed_carrying(seed: &Seed) -> (Invitation, Party, Vec<u8>) {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let ciphertext = seal_with(&existing, &mut session, |plaintext| {
        seed.provision_into(plaintext).expect("slot");
    });
    (invitation, existing, ciphertext)
}

/// A provisioning of the account of [`SEED_A`] carrying `seed`, bound at the
/// new device.
fn bound_carrying(seed: &Seed) -> BoundProvisioning {
    let (invitation, existing, ciphertext) = sealed_carrying(seed);
    receive(&invitation, &existing, &ciphertext)
}

/// A provisioning of the account of [`SEED_A`] with `slot` as the last 64
/// bytes of the plaintext, written past the seed exit: what a broken or
/// hostile sender could send. The frame is the binding, [`TAIL`] and then
/// `in_frame` when there is one.
fn bound_with_slot(slot: &[u8; SEED_LEN], in_frame: Option<&[u8; SEED_LEN]>) -> BoundProvisioning {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let pending = session
        .session_for_tests()
        .session_binding(&existing.device_key, &existing.list)
        .expect("binding");
    let frame_length = BINDING_BYTES + TAIL.len() + in_frame.map_or(0, |bytes| bytes.len());
    let mut raw = vec![0_u8; PROVISIONING_PLAINTEXT_BYTES];
    raw[0] = 1;
    raw[1..PROVISIONING_PADDING_HEADER_BYTES]
        .copy_from_slice(&u32::try_from(frame_length).expect("small").to_be_bytes());
    let frame = &mut raw[PROVISIONING_PADDING_HEADER_BYTES..][..frame_length];
    frame[..BINDING_BYTES].copy_from_slice(pending.binding().as_bytes());
    frame[BINDING_BYTES..BINDING_BYTES + TAIL.len()].copy_from_slice(TAIL);
    if let Some(bytes) = in_frame {
        frame[BINDING_BYTES + TAIL.len()..].copy_from_slice(bytes);
    }
    let slot_start = PROVISIONING_PLAINTEXT_BYTES - SEED_LEN;
    raw[slot_start..].copy_from_slice(slot);
    let ciphertext = pending.seal(&raw).expect("sealed");
    session.mark_sealed_for_tests();
    receive(&invitation, &existing, &ciphertext)
}

fn slot_is_wiped(bound: &BoundProvisioning) -> bool {
    bound.seed_slot_for_tests().iter().all(|byte| *byte == 0)
}

#[test]
fn the_seed_of_a_received_provisioning_is_taken_out_of_the_bound_plaintext() {
    let sent = Seed::from_provisioning(SEED_A).expect("canonical");
    let mut bound = bound_carrying(&sent);
    let taken = bound.take_seed().expect("the sender's seed");
    assert_eq!(
        taken.account_id().expect("account"),
        *bound.initiator().account_id()
    );
    assert_eq!(
        &taken
            .identity()
            .expect("identity")
            .public_key()
            .expect("public key"),
        bound.sender_identity_key()
    );
}

#[test]
fn the_frame_lends_no_seed_byte_before_or_after_the_bind() {
    let sent = Seed::from_provisioning(SEED_A).expect("canonical");
    let (invitation, existing, ciphertext) = sealed_carrying(&sent);
    let holds_the_seed = |bytes: &[u8]| bytes.windows(SEED_LEN).any(|window| window == SEED_A);
    let unbound = open(&invitation, &existing, &ciphertext).expect("opens");
    assert!(!holds_the_seed(unbound.untrusted_frame()));
    let binding = binding_of(&unbound);
    let bound = unbound.bind(&existing.peer(), &binding).expect("binds");
    assert!(!holds_the_seed(bound.frame()));
    assert_eq!(
        bound.seed_slot_for_tests(),
        SEED_A,
        "the seed is in its slot"
    );
}

#[test]
fn the_taken_seed_is_wiped_from_the_plaintext_and_cannot_be_taken_again() {
    let sent = Seed::from_provisioning(SEED_A).expect("canonical");
    let mut bound = bound_carrying(&sent);
    let frame_before = bound.frame().to_vec();
    bound.take_seed().expect("the sender's seed");
    assert!(slot_is_wiped(&bound), "the slot is wiped after the take");
    assert_eq!(
        bound.frame(),
        frame_before.as_slice(),
        "only the slot is wiped"
    );
    assert_eq!(
        bound.take_seed().err(),
        Some(ProvisioningError::SeedNotCanonical)
    );
}

#[test]
fn the_seed_of_another_account_is_refused_and_wiped() {
    // A sender of the account of SEED_A writes the seed of SEED_B: N5 fails in
    // this crate, so no caller can skip it.
    let other = Seed::from_provisioning(SEED_B).expect("canonical");
    let mut bound = bound_carrying(&other);
    assert_eq!(
        bound.take_seed().err(),
        Some(ProvisioningError::SeedNotTheSenders)
    );
    assert!(slot_is_wiped(&bound), "a refused seed is wiped too");
}

#[test]
fn a_seed_that_is_not_canonical_is_refused_without_folding_and_wiped() {
    let mut upper = *SEED_A;
    upper[3] = upper[3].to_ascii_uppercase();
    assert_ne!(&upper, SEED_A, "byte 3 of the fixture seed is a letter");
    let mut spaced = *SEED_A;
    spaced[10] = b' ';
    for bytes in [upper, spaced] {
        let mut bound = bound_with_slot(&bytes, None);
        assert_eq!(
            bound.take_seed().err(),
            Some(ProvisioningError::SeedNotCanonical)
        );
        assert!(slot_is_wiped(&bound), "refused bytes are wiped");
    }
}

#[test]
fn a_provisioning_whose_seed_exit_never_ran_carries_no_seed() {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let ciphertext = seal_with(&existing, &mut session, |_| {});
    let mut bound = receive(&invitation, &existing, &ciphertext);
    assert_eq!(
        bound.take_seed().err(),
        Some(ProvisioningError::SeedNotCanonical)
    );
}

#[test]
fn seed_bytes_written_into_the_frame_are_not_the_seed() {
    // A canonical seed of the sender inside the frame, an empty slot: only
    // the slot is read, so the frame bytes are never taken for the seed.
    let mut bound = bound_with_slot(&[0; SEED_LEN], Some(SEED_A));
    assert_eq!(
        bound.take_seed().err(),
        Some(ProvisioningError::SeedNotCanonical)
    );
    assert_eq!(&bound.frame()[BINDING_BYTES + TAIL.len()..], SEED_A);
}
