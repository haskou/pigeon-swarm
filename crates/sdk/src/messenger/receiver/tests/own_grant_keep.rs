// SPDX-License-Identifier: AGPL-3.0-only
//! The receiver's side of the keep of a sibling's grant (spec section 4.5.5): the keep asks for a
//! list a node served in this open, makes the one learning fetch of the open when there is none,
//! and drops the grant when that fails or does not verify. A real profile and the real keep; the
//! handler is scripted to hold a grant of this device (the tests have no sibling to open a message
//! from, the open and the steps 1 to 4 are the tests of `own_grant_keep.rs` of the profile) and the
//! directory is a double that counts what it was asked.

use std::{
    future::{Future, ready},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_crypto::{
    clock::Clock, identity_records::device_list::RemoteDevice, write_grant::WriteGrant,
};
use pigeon_proto::identity_records::NetworkId;

use super::doubles::{Fixture, Node, ScriptedOpens, Step, no_refill};
use crate::test_network::network;
use crate::{
    error::{SdkError, TransportError},
    own_recheck::OwnListLearner,
    profile::{
        Profile, ReceiveError,
        devices::grants::{
            gate::{Held, HeldGrant, HeldOwnGrant},
            receive::HeldGrantConfirmer,
        },
        pending_publication::{Attempt, RotationError},
    },
};

/// What a learning fetch of the double comes to.
#[derive(Clone, Copy)]
enum Answer {
    /// A list that verified was observed: the served-this-open flag is set.
    Verified,
    /// An answer that was observed but did not verify: the flag stays unset.
    NotVerified,
    /// The node does not answer.
    Fails,
}

/// A class N directory connection that counts the fetches of the own list.
struct CountingDirectory {
    asked: Arc<AtomicUsize>,
    answer: Answer,
}

impl CountingDirectory {
    fn answering(answer: Answer) -> (Box<Self>, Arc<AtomicUsize>) {
        let asked = Arc::new(AtomicUsize::new(0));
        let directory = Box::new(Self {
            asked: Arc::clone(&asked),
            answer,
        });
        (directory, asked)
    }
}

impl OwnListLearner for CountingDirectory {
    fn learn_own_list<'call>(
        &'call mut self,
        profile: &'call Profile,
        _account: &'call Account,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let answer = match self.answer {
            Answer::Verified => {
                profile.mark_own_list_served_for_a_test();
                Ok(())
            }
            Answer::NotVerified => Ok(()),
            Answer::Fails => Err(SdkError::Transport(TransportError::UnexpectedResponse)),
        };
        Box::pin(ready(answer))
    }
}

impl HeldGrantConfirmer for CountingDirectory {
    fn confirm<'call>(
        &'call mut self,
        _profile: &'call Profile,
        _parts: (&'call Account, &'call Arc<dyn Clock>),
        _held: HeldGrant,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>> {
        Box::pin(ready(()))
    }

    fn refill_prekeys<'call>(
        &'call mut self,
        _profile: &'call Profile,
        _network: &'call NetworkId,
    ) -> Pin<Box<dyn Future<Output = Attempt> + 'call>> {
        Box::pin(ready(no_refill()))
    }

    fn keep_static_prekeys<'call>(
        &'call mut self,
        _profile: &'call Profile,
    ) -> Pin<Box<dyn Future<Output = Result<(), RotationError>> + 'call>> {
        Box::pin(ready(Ok(())))
    }
}

fn public() -> NetworkId {
    network(b"public")
}

/// A grant as the wire reader yields it: the mailbox `[7; 32]` in `public` at
/// registration version 1.
fn grant() -> pigeon_crypto::write_grant::ReceivedWriteGrant {
    let mut record = vec![1, 6];
    record.extend_from_slice(b"public");
    record.extend_from_slice(&[7_u8; 32]);
    record.extend_from_slice(&[9_u8; 32]);
    record.extend_from_slice(&1_u64.to_be_bytes());
    WriteGrant::parse(&record).unwrap()
}

/// A scene whose handler holds a grant of this device for `blob`, and the
/// device that sent it.
fn scene_holding(
    fixture: &Fixture,
    node: &Node,
    source: BlobSource,
) -> (Vec<u8>, ScriptedOpens, RemoteDevice) {
    let blob = b"a message of a sibling".to_vec();
    node.put(source, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[Step::Control]);
    let (held, sender) = HeldOwnGrant::of_this_device_for_a_test(&fixture.scene.profile, grant());
    opens.holds(&blob, Held::Own(held));
    (blob, opens, sender)
}

/// Whether the profile of `fixture` keeps the grant of `sender` in `public`.
fn keeps(fixture: &Fixture, sender: &RemoteDevice) -> bool {
    fixture
        .scene
        .profile
        .held_grant(sender, &public())
        .unwrap()
        .is_some()
}

// R3

#[tokio::test]
async fn with_no_list_served_in_this_open_one_fetch_is_made_and_the_grant_is_kept() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (_blob, opens, sender) = scene_holding(&fixture, &node, BlobSource::Mailbox);
    let (directory, asked) = CountingDirectory::answering(Answer::Verified);
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens))
        .with_directory(directory);

    receiver.poll().await.unwrap();

    assert_eq!(asked.load(Ordering::SeqCst), 1, "one fetch");
    assert!(keeps(&fixture, &sender));
}

#[tokio::test]
async fn with_no_directory_connection_and_no_served_list_the_grant_is_dropped() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (_blob, opens, sender) = scene_holding(&fixture, &node, BlobSource::Mailbox);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    let returned = receiver.poll().await.unwrap();

    assert!(returned.is_some(), "the message outcome stands");
    assert!(!keeps(&fixture, &sender));
}

#[tokio::test]
async fn a_fetch_that_fails_drops_the_grant_and_the_message_stands() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (_blob, opens, sender) = scene_holding(&fixture, &node, BlobSource::Mailbox);
    let (directory, asked) = CountingDirectory::answering(Answer::Fails);
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens))
        .with_directory(directory);

    let returned = receiver.poll().await.unwrap();

    assert!(returned.is_some(), "the message outcome stands");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert!(!keeps(&fixture, &sender));
}

#[tokio::test]
async fn an_answer_that_did_not_verify_drops_the_grant() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (_blob, opens, sender) = scene_holding(&fixture, &node, BlobSource::Mailbox);
    let (directory, asked) = CountingDirectory::answering(Answer::NotVerified);
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens))
        .with_directory(directory);

    receiver.poll().await.unwrap();

    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert!(!keeps(&fixture, &sender));
}

#[tokio::test]
async fn a_list_served_earlier_in_this_open_is_kept_with_no_request() {
    let fixture = Fixture::new();
    fixture.scene.profile.mark_own_list_served_for_a_test();
    let node = Node::default();
    let (_blob, opens, sender) = scene_holding(&fixture, &node, BlobSource::Mailbox);
    let (directory, asked) = CountingDirectory::answering(Answer::Fails);
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens))
        .with_directory(directory);

    receiver.poll().await.unwrap();

    assert_eq!(asked.load(Ordering::SeqCst), 0, "no request");
    assert!(keeps(&fixture, &sender));
}

#[tokio::test]
async fn the_one_fetch_of_the_open_is_spent_by_an_earlier_refusal() {
    let fixture = Fixture::new();
    let node = Node::default();
    let refused = b"a message of a sibling the list does not name".to_vec();
    node.put(BlobSource::Mailbox, refused.clone());
    let (_blob, opens, sender) = scene_holding(&fixture, &node, BlobSource::Mailbox);
    opens.script(
        &refused,
        &[
            Step::Refuses(|| ReceiveError::OwnHolderNotKept),
            Step::Refuses(|| ReceiveError::OwnHolderNotKept),
        ],
    );
    let (directory, asked) = CountingDirectory::answering(Answer::NotVerified);
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens))
        .with_directory(directory);

    receiver.poll().await.unwrap();
    receiver.poll().await.unwrap();

    assert_eq!(asked.load(Ordering::SeqCst), 1, "the tried flag is shared");
    assert!(!keeps(&fixture, &sender));
}

// R8

#[tokio::test]
async fn both_sources_take_the_same_rule() {
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        let fixture = Fixture::new();
        let node = Node::default();
        let (_blob, opens, sender) = scene_holding(&fixture, &node, source);
        let (directory, asked) = CountingDirectory::answering(Answer::Verified);
        let mut receiver = fixture
            .receiver_opening(&node, Box::new(opens))
            .with_directory(directory);

        receiver.poll().await.unwrap();

        assert_eq!(asked.load(Ordering::SeqCst), 1, "{source:?}: one fetch");
        assert!(keeps(&fixture, &sender), "{source:?}: kept");
    }
}
