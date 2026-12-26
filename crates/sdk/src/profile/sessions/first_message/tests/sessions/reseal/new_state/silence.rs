// SPDX-License-Identifier: AGPL-3.0-only
//! What a long silence costs both sides, and what it tells the sender: nothing that says whether
//! the receiver deleted, evicted, refused or never read the message.

use pigeon_core::message_requests::SESSION_BYTES_BOUND;
use pigeon_crypto::hex;
use pigeon_proto::directory::DirectoryRequest;

use super::super::super::{
    confirmation::{alices_devices, alices_list, send_through},
    history::SharedDirectory,
    own_support::keep,
    revoked_support::key_of,
};
use super::*;

/// The waits before a new seal in the sixty days that a prekey pair and its grace last when the
/// queues are read to the end and the node confirms the new bundle.
const WAITS: usize = 20;

/// The bytes of the session rows that `owner` holds for the devices of `account`.
fn session_bytes(owner: &Party, account: &AccountId) -> u64 {
    let digits = hex::encode(account.as_bytes());
    let database = &owner.profile.database;
    database
        .names_with_prefix("session.v1.")
        .unwrap()
        .iter()
        .filter(|name| name.contains(&digits))
        .map(|name| database.get(name).unwrap().unwrap().len() as u64)
        .sum()
}

#[tokio::test]
async fn sixty_days_without_an_answer_to_three_devices_stay_inside_the_limits_of_a_request() {
    let clock = start();
    let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
    let mut bob = party_in("bob", 3, 1, &environment).await;
    let mut alices = Vec::new();
    for device in 1..=3 {
        alices.push(party_in("alice", 3, device, &environment).await);
    }
    let mut devices = alices_devices(&alices[0]);
    for other in &alices[1..] {
        devices
            .add(other.account.device_id(), key_of(other))
            .unwrap();
    }
    let list = alices_list(&alices[0], FIRST_VERSION + 1, &devices);
    // Every device of one account holds the same records: one identity document and the joint list.
    keep(&alices[0], &list);
    let records = alices[0].profile.database.get("own.records.v1").unwrap();
    for other in &alices[1..] {
        other.plant_row_at("own.records.v1", records.as_ref().unwrap());
    }
    let node = node_of(&mut bob);
    let mut chats = Vec::new();
    for alice in &alices {
        let node = OneNode {
            directory: Arc::clone(&node.directory),
            mesh: Mesh::default(),
        };
        chats.push(Chat::open(alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await);
    }

    for wait in 0..=WAITS {
        for chat in &mut chats {
            let known = taken(chat);
            let sealed_again = chat.resend().await.sent();
            assert_eq!(sealed_again, usize::from(wait > 0), "wait {wait}");
            chat.say(&format!("text {wait}")).await;
            let mut inbox = bob
                .profile
                .inbox(Arc::new(clock.wall_clock()))
                .reading(&bob.profile.use_for_tests(b"public"));
            let mut blobs = new_blobs(chat, known);
            let newest = blobs.pop().unwrap();
            // The new seal of a text that was read shows nothing.
            for blob in blobs {
                let opened = open_in(&bob, &mut inbox, &blob).map(drop);
                assert!(
                    matches!(opened, Err(ReceiveError::AlreadyShown)),
                    "wait {wait}: {opened:?}"
                );
            }
            // The newest text opens at every wait, the last one too. The request has no room for
            // the last few of the 63 texts, which it says.
            let opened = open_in(&bob, &mut inbox, &newest).map(drop);
            assert!(opened.is_ok(), "wait {wait}: {opened:?}");
        }
        clock.advance(WAIT);
    }

    let states = bob
        .profile
        .database
        .names_with_prefix("seen-base-key.v1.")
        .unwrap()
        .len();
    assert_eq!(
        states,
        alices.len() * (WAITS + 1),
        "one state for each wait"
    );
    assert!(states < 64);
    let received = session_bytes(&bob, &alices[0].account_id());
    assert!(received < SESSION_BYTES_BOUND, "{received} bytes");
    for alice in &alices {
        let sent = session_bytes(alice, &bob.account_id());
        assert!(sent < SESSION_BYTES_BOUND, "{sent} bytes");
    }
}

/// What Bob does with the message request of Alice.
#[derive(Debug, Clone, Copy)]
enum Silence {
    Deletes,
    Evicts,
    NeverReads,
    Refuses,
}

/// What Alice sees and asks for in one step: the state of her text, her requests to the directory
/// and the intros and `Put`s that reached a node.
type Step = (DeliveryState, Vec<DirectoryRequest>, usize, usize);

fn step(chat: &Chat<'_>, id: &MessageId, asked: usize) -> Step {
    (
        chat.state(id),
        chat.directory.lock().unwrap().requests[asked..].to_vec(),
        chat.mesh.intro_attempts(),
        chat.mesh.all_put_attempts(),
    )
}

/// How many requests the directory of `chat` got so far.
fn asked(chat: &Chat<'_>) -> usize {
    chat.directory.lock().unwrap().requests.len()
}

/// Bob gets the newest blob of Alice, and `silence` is what he does.
async fn receives(bob: &Party, chat: &Chat<'_>, silence: Silence, round: usize) {
    if matches!(silence, Silence::NeverReads) {
        return;
    }
    let newest = stored_intro_blobs(&chat.mesh).pop().unwrap();
    let _cap = lower_request_cap(1);
    let opened = open(bob, &newest);
    if matches!(silence, Silence::Refuses) {
        assert!(matches!(opened, Err(ReceiveError::StrangerRefused)));
        return;
    }
    if round == 0 {
        assert_eq!(requested(bob, chat.alice), ["hello"]);
    }
    match silence {
        // A copy of the text that he read brings no request back, so there is one to delete once.
        Silence::Deletes if round == 0 => bob
            .profile
            .delete_message_request(&chat.alice.account_id())
            .unwrap(),
        Silence::Evicts => {
            let stranger = party(["carol", "mallory"][round], 3).await;
            let mut directory =
                DirectoryClient::new(SharedDirectory::of(Arc::clone(&chat.directory)));
            let first = send_through(&stranger, &mut directory, bob, b"newer").await;
            open(bob, &first.unwrap()).unwrap();
        }
        _ => {}
    }
    assert_eq!(requested(bob, chat.alice), [""; 0]);
}

#[tokio::test]
async fn the_sender_sees_and_asks_the_same_whatever_silence_it_meets() {
    let mut seen = Vec::new();
    for silence in [
        Silence::Deletes,
        Silence::Evicts,
        Silence::NeverReads,
        Silence::Refuses,
    ] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        if matches!(silence, Silence::Refuses) {
            bob.profile.set_refuses_strangers(true).unwrap();
        }
        let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
        let mut before = asked(&chat);
        let (_, id) = chat.say("hello").await;
        let mut steps = vec![step(&chat, &id, before)];
        for round in 0..2 {
            receives(&bob, &chat, silence, round).await;
            clock.advance(WAIT);
            before = asked(&chat);
            chat.resend().await;
            steps.push(step(&chat, &id, before));
        }
        seen.push((silence, steps));
    }

    let (_, unread) = &seen[2];
    let states: Vec<_> = unread.iter().map(|step| step.0).collect();
    assert_eq!(
        states,
        [
            DeliveryState::Sent,
            DeliveryState::Sent,
            DeliveryState::Failed(FailedReason::Unanswered)
        ]
    );
    for (silence, steps) in &seen {
        assert!(
            steps == unread,
            "{silence:?} differs from an unread message"
        );
    }
}
