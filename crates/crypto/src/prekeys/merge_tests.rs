// SPDX-License-Identifier: AGPL-3.0-only
//! Merging a new one-time prekey batch into the held private prekeys: the
//! held keys stay, the set stays within `MAX_HELD_ONE_TIME_PREKEYS` with no
//! id twice, and a refused batch leaves the set as it was. Real libsignal
//! prekeys and sessions, no stand-ins.

use std::sync::Arc;

use super::*;
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::mothers;
use crate::prekey_batch::generate_one_time_prekeys;
use crate::random::AbortingRng;
use crate::test_directory::{DevicePeer, Offer, offer_holding};
use pigeon_keys::ids::OneTimePrekeyId;

const REGISTRATION_ID: u32 = 4243;

fn device() -> DeviceId {
    DeviceId::new(2).expect("valid")
}

fn clock() -> Arc<FixedClock> {
    Arc::new(clock_at_millis(1_700_000_000_000))
}

/// The offer of the receiving device (its static bundle and one one-time
/// prekey) and its private prekeys, holding that one plus `extra` more.
fn holding(extra: usize) -> (Offer, PrivatePrekeys) {
    let identity = mothers::seed_b()
        .expect("seed")
        .identity()
        .expect("identity");
    offer_holding(
        &identity,
        device(),
        RegistrationId::new(REGISTRATION_ID).expect("valid"),
        &*clock(),
        extra,
    )
}

/// A fresh batch of `count` keys whose ids the set does not hold.
fn fresh_batch(held: &PrivatePrekeys, count: usize) -> PrivateOneTimePrekeys {
    let ids = held.one_time_prekey_ids();
    let (_, batch) = generate_one_time_prekeys(count, &|id| ids.contains(&id)).expect("batch");
    batch
}

/// A batch of one new key pair under `id`.
fn batch_with_id(id: u32) -> PrivateOneTimePrekeys {
    let (public, private) = pigeon_keys::curve::generate_pair(&mut AbortingRng).expect("pair");
    PrivateOneTimePrekeys(vec![OneTimePrekeySecret::new(
        OneTimePrekeyId::from(id),
        public,
        private,
    )])
}

/// The canonical plaintext of the set: equal bytes mean equal keys and order.
fn plaintext(prekeys: &PrivatePrekeys) -> Vec<u8> {
    prekeys.encode().expect("encodes").to_vec()
}

#[test]
fn a_merged_batch_follows_the_held_keys_which_keep_their_order() {
    let (_, mut held) = holding(3);
    let before = held.one_time_prekey_ids();
    let batch = fresh_batch(&held, 2);
    let batch_ids: Vec<u32> = batch
        .0
        .iter()
        .map(|secret| u32::from(secret.id()))
        .collect();

    held.add_one_time_prekeys(batch).expect("merged");

    let expected: Vec<u32> = before.iter().copied().chain(batch_ids).collect();
    assert_eq!(held.one_time_prekey_ids(), expected);
}

/// The held key that a published offer named still opens the first message
/// after a merge: the merge kept its private half, not only its id.
#[test]
fn a_held_key_still_opens_its_first_message_after_a_merge() {
    let (offer, mut held) = holding(2);
    let batch = fresh_batch(&held, 5);
    held.add_one_time_prekeys(batch).expect("merged");

    let sender = DevicePeer::of(mothers::provisioning_a(), 1);
    let receiver = DevicePeer::of(mothers::provisioning_b(), 2);
    let mut session = sender.initiate_to(
        RegistrationId::generate(),
        &receiver,
        &offer.public,
        Some(&offer.one_time),
        clock(),
    );
    let first = sender.seal_first(&mut session, b"after the merge");

    let opened = receiver
        .open_first(&sender, &held, &Vec::new(), &first, clock())
        .expect("opens");
    assert_eq!(&opened.plaintext[64..], b"after the merge");
}

#[test]
fn a_batch_that_fills_the_set_to_the_cap_is_merged() {
    let (_, mut held) = holding(59);
    let batch = fresh_batch(&held, MAX_HELD_ONE_TIME_PREKEYS - 60);

    held.add_one_time_prekeys(batch).expect("merged at the cap");

    assert_eq!(held.one_time_prekey_ids().len(), MAX_HELD_ONE_TIME_PREKEYS);
}

#[test]
fn a_batch_one_key_over_the_cap_is_refused_and_the_set_is_unchanged() {
    let (_, mut held) = holding(59);
    let before = plaintext(&held);
    let batch = fresh_batch(&held, MAX_HELD_ONE_TIME_PREKEYS - 60 + 1);

    assert_eq!(
        held.add_one_time_prekeys(batch),
        Err(CryptoError::TooManyOneTimePrekeys)
    );
    assert_eq!(plaintext(&held), before);
}

#[test]
fn a_batch_that_repeats_a_held_id_is_refused_and_the_set_is_unchanged() {
    let (_, mut held) = holding(3);
    let before = plaintext(&held);
    let repeated = held.one_time_prekey_ids()[2];

    assert_eq!(
        held.add_one_time_prekeys(batch_with_id(repeated)),
        Err(CryptoError::DuplicateOneTimePrekeyId)
    );
    assert_eq!(plaintext(&held), before);
}

#[test]
fn a_batch_that_repeats_an_id_of_its_own_is_refused_and_the_set_is_unchanged() {
    let (_, mut held) = holding(3);
    let before = plaintext(&held);
    let mut batch = fresh_batch(&held, 2);
    let repeated = batch.0[0].id();
    let (public, private) = pigeon_keys::curve::generate_pair(&mut AbortingRng).expect("pair");
    batch
        .0
        .push(OneTimePrekeySecret::new(repeated, public, private));

    assert_eq!(
        held.add_one_time_prekeys(batch),
        Err(CryptoError::DuplicateOneTimePrekeyId)
    );
    assert_eq!(plaintext(&held), before);
}

/// The cap is checked before the ids: a batch that is both too large and
/// repeats an id is refused for its size.
#[test]
fn a_batch_over_the_cap_that_also_repeats_an_id_is_refused_for_the_cap() {
    let (_, mut held) = holding(MAX_HELD_ONE_TIME_PREKEYS - 1);
    let repeated = held.one_time_prekey_ids()[0];

    assert_eq!(
        held.add_one_time_prekeys(batch_with_id(repeated)),
        Err(CryptoError::TooManyOneTimePrekeys)
    );
    assert_eq!(held.one_time_prekey_ids().len(), MAX_HELD_ONE_TIME_PREKEYS);
}

#[test]
fn an_empty_batch_is_merged_into_a_full_set_and_changes_nothing() {
    let (_, mut held) = holding(MAX_HELD_ONE_TIME_PREKEYS - 1);
    let before = plaintext(&held);

    held.add_one_time_prekeys(PrivateOneTimePrekeys(Vec::new()))
        .expect("nothing to add");

    assert_eq!(plaintext(&held), before);
}
