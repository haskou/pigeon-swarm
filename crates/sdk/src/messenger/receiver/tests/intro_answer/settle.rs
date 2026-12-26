// SPDX-License-Identifier: AGPL-3.0-only
//! The settle of the owed acknowledgements, over the accounts and over the entries of one: it
//! gives the thread back between two rows, touches none once the handle closes, and what it did
//! not reach is settled once by the next drain.

use std::{pin::pin, task::Waker, time::Duration};

use pigeon_core::seen_messages::PER_SENDER_CAP;
use pigeon_crypto::local_protection::MonotonicClock as _;
use pigeon_platform::monotonic::SuspendCountingClock;

use super::*;
use crate::{
    closing::{
        Closing,
        tests::{already_requested, counted_after_each_poll},
    },
    linking::InboxOutcome,
};

/// Bob owes Alice three acknowledgements.
async fn three_owed_to_alice() -> Scene {
    let scene = Scene::new().await;
    for number in 1..=3 {
        scene.bob.profile.plant_owed_id_for_a_test(
            &scene.alice.id(),
            &id_of(number),
            scene.alice.account.device_id(),
        );
    }
    scene
}

/// A profile that owes three accounts one acknowledgement each.
fn one_owed_to_each_of_three() -> Fixture {
    let fixture = Fixture::new();
    let profile = &fixture.scene.profile;
    for seed in [
        mothers::provisioning_b(),
        mothers::provisioning_c(),
        mothers::provisioning_d(),
    ] {
        let peer = held_peer(&fixture, seed, &[b"public"]);
        profile.add_correspondent_crypto(peer.account_id()).unwrap();
        profile.plant_owed_id_for_a_test(peer.account_id(), &id_of(1), peer.device_id());
    }
    fixture
}

fn receiver_counting<'p>(
    profile: &'p Profile,
    recorder: &CountedAcks,
) -> Receiver<'p, OwnConnection, Outbound> {
    let directory = Box::new(recorder.clone());
    bobs_receiver(profile, &Arc::default(), &Node::default(), directory)
}

#[test]
fn a_settle_gives_the_thread_back_between_two_accounts() {
    let fixture = one_owed_to_each_of_three();
    let recorder = CountedAcks::default();
    let mut receiver = receiver_counting(&fixture.scene.profile, &recorder);

    let counts = counted_after_each_poll(receiver.settle_owed_acks(None), || recorder.asked());

    assert_eq!(counts, [1, 2, 3]);
}

#[tokio::test]
async fn a_settle_gives_the_thread_back_between_two_entries_of_one_account() {
    let scene = three_owed_to_alice().await;
    let recorder = CountedAcks::default();
    let mut receiver = receiver_counting(&scene.bob.profile, &recorder);

    let counts = counted_after_each_poll(receiver.settle_owed_acks(None), || recorder.asked());

    assert_eq!(counts, [1, 2, 3]);
}

#[tokio::test]
async fn a_settle_touches_no_entry_once_a_close_was_requested() {
    let scene = three_owed_to_alice().await;
    let recorder = CountedAcks::default();
    let mut receiver = receiver_counting(&scene.bob.profile, &recorder);
    receiver.closing = already_requested();

    receiver.settle_owed_after_drain(false).await;

    assert_eq!(recorder.asked(), 0);
    receiver.closing = Closing::never();
    receiver.settle_owed_after_drain(false).await;
    assert_eq!(recorder.asked(), 3, "a settle that stopped is not a settle");
    receiver.settle_owed_after_drain(false).await;
    assert_eq!(recorder.asked(), 3, "a settle that ended is the one");
}

/// A device that took the id of another one leaves the entries of the old key behind, as many as
/// the set holds for one account. One listing settles them all and still gives the good one.
#[tokio::test]
async fn the_entries_of_a_replaced_device_settle_in_one_listing_and_the_good_one_is_asked_once() {
    let scene = Scene::new().await;
    let (alice, profile) = (scene.alice.id(), &scene.bob.profile);
    let device_id = scene.alice.account.device_id();
    profile.plant_owed_ids_for_a_test(&alice, PER_SENDER_CAP - 1, device_id, Some([7; 32]));
    profile.plant_owed_id_for_a_test(&alice, &id_of(1), device_id);
    let recorder = CountedAcks::default();
    let mut receiver = receiver_counting(profile, &recorder);
    let clock = SuspendCountingClock::process();

    let before = clock.now();
    receiver.settle_owed_acks(None).await;
    println!(
        "settle of {} stale entries and a good one: {:?}",
        PER_SENDER_CAP - 1,
        clock.now().saturating_sub(before)
    );

    assert_eq!(recorder.asked(), 1);
    assert_eq!(profile.owed_acks(None).len(), 1, "the good one stays owed");
}

/// The longest a close waits inside the settle: the listing of the largest set of one account with
/// its first acknowledgement, or one more row.
#[ignore = "a measurement of the lock bound: run it alone, on a quiet machine"]
#[tokio::test]
async fn the_longest_step_of_the_largest_settle_is_inside_the_lock_bound() {
    const LOCK_BOUND: Duration = Duration::from_secs(5);
    let mut scene = Scene::new().await;
    let node = Node::default();
    node.put(BlobSource::Mailbox, sealed_with_a_grant(&mut scene).await);
    let served = std::mem::replace(
        &mut scene.alice.served,
        DirectoryClient::new(MemoryDirectory::default()),
    );
    let profile = &scene.bob.profile;
    let mut receiver = bobs_receiver(profile, &scene.sent, &node, Box::new(served));
    receiver.poll().await.unwrap();
    let device_id = scene.alice.account.device_id();
    profile.plant_owed_ids_for_a_test(&scene.alice.id(), PER_SENDER_CAP, device_id, None);
    let clock = SuspendCountingClock::process();

    let mut settle = pin!(receiver.settle_owed_acks(None));
    let mut steps = Vec::new();
    loop {
        let before = clock.now();
        let polled = settle
            .as_mut()
            .poll(&mut std::task::Context::from_waker(Waker::noop()));
        steps.push(clock.now().saturating_sub(before));
        if polled.is_ready() {
            break;
        }
    }

    let (first, longest) = (steps[0], *steps[1..].iter().max().unwrap());
    let whole: Duration = steps.iter().sum();
    println!(
        "settle of {PER_SENDER_CAP} owed entries: listing and first row {first:?}, longest other \
         row {longest:?}, {} steps in {whole:?}",
        steps.len()
    );
    assert!(first.max(longest) < LOCK_BOUND);
}

/// A text of Alice for Bob's own mailbox that carries her grant.
async fn sealed_with_a_grant(scene: &mut Scene) -> Vec<u8> {
    let alice = &scene.alice.profile;
    alice
        .create(&SdkNetworkId::from_proto(public()), &SystemClock)
        .unwrap();
    crate::profile::test_mailboxes::register_at_the_test_node(alice, &public());
    alice.add_correspondent_crypto(&scene.bob.id()).unwrap();
    let bob_device = (scene.bob.id(), scene.bob.account.device_id());
    alice_seals(&scene.alice, &mut scene.bob.served, bob_device, b"cut").await
}

/// The cut comes where a close or a caller that left cuts a read: at the first yield of the settle
/// that the grant of the message starts.
#[tokio::test]
async fn a_poll_cut_after_the_first_acknowledgement_keeps_its_message_and_the_others_owed() {
    let mut scene = three_owed_to_alice().await;
    let sealed = sealed_with_a_grant(&mut scene).await;
    let node = Node::default();
    node.put(BlobSource::Mailbox, sealed);
    let served = std::mem::replace(
        &mut scene.alice.served,
        DirectoryClient::new(MemoryDirectory::default()),
    );
    let profile = &scene.bob.profile;
    let mut receiver = bobs_receiver(profile, &scene.sent, &node, Box::new(served));
    let queued = || {
        let left = profile.outbox_left_rows(&scene.alice.id()).unwrap();
        left.to_send.iter().map(|row| row.copies).sum::<usize>()
    };
    let owed = || profile.owed_acks(None).len();
    assert_eq!((owed(), queued()), (3, 0));

    let cut = pin!(receiver.poll()).poll(&mut std::task::Context::from_waker(Waker::noop()));

    assert!(cut.is_pending(), "the settle gave the thread back");
    let at_the_cut = queued();
    assert_eq!(owed(), 2, "the first one was queued");
    let Some(InboxOutcome::Message(text, _)) = receiver.poll().await.unwrap() else {
        panic!("the message of the cut poll is given to the next one");
    };
    assert_eq!(*text, b"cut");
    assert_eq!(owed(), 2, "the read alone settles nothing more");
    receiver.settle_owed_after_drain(false).await;
    assert_eq!(owed(), 2, "a drain waits for the settle that was cut");
    assert!(receiver.poll().await.unwrap().is_none());
    assert_eq!(owed(), 0, "the next poll goes on with it");
    assert_eq!(queued(), at_the_cut + 2, "and queues one copy for each");
}
