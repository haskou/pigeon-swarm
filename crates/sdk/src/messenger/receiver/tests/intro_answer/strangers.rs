// SPDX-License-Identifier: AGPL-3.0-only
//! What the receiver does with the messages of a stranger while the profile refuses them (ADR 0021
//! section 2.7.1): each is confirmed in the round it is read, so a full page of them holds nothing
//! back, and the log names nobody. The strangers and the correspondent are real profiles with real
//! sessions, and the blobs go to the real inbox.

use pigeon_proto::mailbox_v1::limits::MAX_GET_BLOBS;

use super::*;
use crate::{
    linking::InboxOutcome, messenger::receiver::tests::doubles::digest_of,
    profile::tests::log_capture::Capture, text_display::lowercase_hex,
};

/// Bob, who refuses strangers, with `count` first messages of Carol, a stranger, in his intro
/// queue in front of the message of Alice, whom he accepted.
async fn alice_behind_a_stranger(count: usize) -> (Scene, Peer) {
    let mut scene = Scene::new().await;
    let carol = peer("carol", 1).await;
    scene.node.drop_oldest(BlobSource::IntroQueue);
    for number in 0..count {
        let text = format!("message {number}");
        let blob = carol
            .first_message_to(&mut scene.bob, text.as_bytes())
            .await;
        scene.node.put(BlobSource::IntroQueue, blob);
    }
    scene.node.put(BlobSource::IntroQueue, scene.first.clone());
    scene.bob.profile.set_refuses_strangers(true).unwrap();
    (scene, carol)
}

fn receiver_of(scene: &Scene) -> Receiver<'_, OwnConnection, Outbound> {
    let directory = Box::new(CountedAcks::default());
    bobs_receiver(&scene.bob.profile, &scene.sent, &scene.node, directory)
}

#[tokio::test]
async fn a_full_page_of_refused_messages_is_confirmed_in_its_round_and_the_next_message_opens() {
    let (scene, carol) = alice_behind_a_stranger(MAX_GET_BLOBS).await;
    let mut receiver = receiver_of(&scene);

    let first = receiver.poll().await.unwrap();

    assert!(first.is_none(), "nothing of the stranger is shown");
    let confirms = scene.node.confirms();
    assert_eq!(confirms.len(), 1, "one confirm of the whole page");
    assert_eq!(confirms[0].digests.len(), MAX_GET_BLOBS);
    assert!(!confirms[0].digests.contains(&digest_of(&scene.first)));
    assert_eq!(
        scene.node.held(BlobSource::IntroQueue),
        vec![scene.first.clone()]
    );

    let second = receiver.poll().await.unwrap();

    let Some(InboxOutcome::Message(text, _) | InboxOutcome::UnconfirmedMessage(text)) = second
    else {
        panic!("the message of the correspondent opens on the next poll");
    };
    assert_eq!(text.as_slice(), b"hello bob");
    let of_carol = scene.bob.profile.contact_crypto(&carol.id()).unwrap();
    assert!(of_carol.is_none(), "the stranger left no contact");
}

#[tokio::test]
async fn the_log_of_a_refused_message_names_neither_the_account_nor_the_text() {
    let capture = Capture::install();
    let (scene, carol) = alice_behind_a_stranger(1).await;

    receiver_of(&scene).poll().await.unwrap();

    let logged = capture.text();
    assert_eq!(
        logged
            .matches("dropped a message of a stranger, as the user set")
            .count(),
        1,
        "{logged}"
    );
    assert!(!logged.contains("skipped a blob"), "{logged}");
    for named in [
        lowercase_hex(carol.id().as_bytes()),
        String::from("message 0"),
    ] {
        assert!(!logged.contains(&named), "{logged}");
    }
}
