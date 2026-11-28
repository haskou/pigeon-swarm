// SPDX-License-Identifier: AGPL-3.0-only
//! The public halves of held one-time prekeys, read for a batch that offers
//! them again: the pair that was published, in the order asked, and nothing of
//! the private halves. Real libsignal prekeys and sessions, no stand-ins.

use std::sync::Arc;

use super::*;
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::mothers;
use crate::prekey_batch::generate_one_time_prekeys;
use crate::test_directory::{DevicePeer, Offer, offer_holding};

const REGISTRATION_ID: u32 = 4244;

fn device() -> DeviceId {
    DeviceId::new(2).expect("valid")
}

fn clock() -> Arc<FixedClock> {
    Arc::new(clock_at_millis(1_700_000_000_000))
}

/// The offer of the receiving device and its private prekeys, holding the offered
/// key and `extra` more.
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

/// A batch of `count` keys merged into `held`; the public halves as published.
fn merged_batch(held: &mut PrivatePrekeys, count: usize) -> Vec<OneTimePrekey> {
    let ids = held.one_time_prekey_ids();
    let (public, private) =
        generate_one_time_prekeys(count, &|id| ids.contains(&id)).expect("batch");
    held.add_one_time_prekeys(private).expect("merged");
    public
}

#[test]
fn the_public_halves_are_the_pairs_that_were_published_in_the_order_asked() {
    let (_, mut held) = holding(2);
    let published = merged_batch(&mut held, 5);
    let asked = [published[3], published[0], published[4]];
    let ids: Vec<u32> = asked.iter().map(|key| key.id).collect();

    assert_eq!(held.one_time_public_halves(&ids), Some(asked.to_vec()));
}

#[test]
fn no_id_asked_for_is_an_empty_answer_and_a_repeated_id_is_answered_each_time() {
    let (_, mut held) = holding(0);
    let published = merged_batch(&mut held, 2);

    assert_eq!(held.one_time_public_halves(&[]), Some(Vec::new()));
    assert_eq!(
        held.one_time_public_halves(&[published[1].id, published[1].id]),
        Some(vec![published[1], published[1]])
    );
}

#[test]
fn one_id_that_is_not_held_makes_the_whole_answer_none() {
    let (_, mut held) = holding(1);
    let published = merged_batch(&mut held, 3);
    let missing = (1..=MAX_PREKEY_ID)
        .find(|id| !held.one_time_prekey_ids().contains(id))
        .expect("a free id");

    assert_eq!(
        held.one_time_public_halves(&[published[0].id, missing]),
        None,
        "a missing id last"
    );
    assert_eq!(
        held.one_time_public_halves(&[missing, published[0].id]),
        None,
        "a missing id first"
    );
}

#[test]
fn a_key_that_was_removed_is_not_answered() {
    let (_, mut held) = holding(1);
    let published = merged_batch(&mut held, 2);
    assert!(held.remove_one_time_prekey(published[0].id));

    assert_eq!(held.one_time_public_halves(&[published[0].id]), None);
    assert_eq!(
        held.one_time_public_halves(&[published[1].id]),
        Some(vec![published[1]])
    );
}

#[test]
fn reading_the_public_halves_leaves_the_sealed_encoding_of_the_set_as_it_was() {
    let (_, mut held) = holding(3);
    let published = merged_batch(&mut held, 4);
    let before = held.encode().expect("encodes").to_vec();
    let ids: Vec<u32> = published.iter().map(|key| key.id).collect();

    held.one_time_public_halves(&ids).expect("held");

    assert_eq!(held.encode().expect("encodes").to_vec(), before);
}

/// The key read back opens a first message: its public half matches the
/// private half the set still holds.
#[test]
fn a_public_half_read_back_is_the_one_a_first_message_to_the_held_key_opens_with() {
    let (offer, mut held) = holding(2);
    let published = merged_batch(&mut held, 3);
    let offered_again = held
        .one_time_public_halves(&[published[1].id])
        .expect("held")[0];
    let sender = DevicePeer::of(mothers::provisioning_a(), 1);
    let receiver = DevicePeer::of(mothers::provisioning_b(), 2);
    let mut session = sender.initiate_to(
        RegistrationId::generate(),
        &receiver,
        &offer.public,
        Some(&offered_again),
        clock(),
    );
    let first = sender.seal_first(&mut session, b"offered again");

    let opened = receiver
        .open_first(&sender, &held, &Vec::new(), &first, clock())
        .expect("opens");

    assert_eq!(&opened.plaintext[64..], b"offered again");
}
