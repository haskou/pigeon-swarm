// SPDX-License-Identifier: AGPL-3.0-only
//! The one fetch of the own list that a refused sibling message triggers (spec
//! section 3.10.4 point 4; card PS-1309, tests L13 to L16 of the holder note):
//! the receiver asks its class N directory connection once per profile open,
//! marks the try before the request, and opens the blob once more. The
//! refusals the fetch could not change trigger nothing. A real profile and a
//! scripted handler that refuses with the variant under test; the directory is
//! a double that counts what it was asked and adopts nothing (the adoption is
//! the test of `own_adoption`).

use std::{
    future::{Future, ready},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_crypto::clock::Clock;

use super::doubles::{Fixture, Node, ScriptedOpens, Step};
use crate::{
    error::{SdkError, TransportError},
    own_recheck::OwnListLearner,
    profile::{
        Profile, ReceiveError,
        devices::grants::{gate::HeldGrant, receive::HeldGrantConfirmer},
    },
};

/// A class N directory connection that counts the fetches of the own list and
/// answers each as `answer` says.
struct CountingDirectory {
    asked: Arc<AtomicUsize>,
    answer: fn() -> Result<(), SdkError>,
}

impl CountingDirectory {
    fn answering(answer: fn() -> Result<(), SdkError>) -> (Box<Self>, Arc<AtomicUsize>) {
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
        _profile: &'call Profile,
        _account: &'call Account,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        Box::pin(ready((self.answer)()))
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
}

fn unreachable_node() -> Result<(), SdkError> {
    Err(SdkError::Transport(TransportError::UnexpectedResponse))
}

const NOT_KEPT: Step = Step::Refuses(|| ReceiveError::OwnHolderNotKept);

#[tokio::test]
async fn a_sibling_message_before_any_served_list_triggers_one_fetch_and_opens_on_the_second_route()
{
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"a sibling message".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[NOT_KEPT, Step::Opens]);
    let (directory, asked) = CountingDirectory::answering(|| Ok(()));
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens.clone()))
        .with_directory(directory);

    let returned = receiver.poll().await.unwrap();

    assert!(returned.is_some(), "the second route opened the blob");
    assert_eq!(asked.load(Ordering::SeqCst), 1, "one fetch");
    assert_eq!(opens.times_given(&blob), 2, "opened once more, not twice");
}

#[tokio::test]
async fn the_second_result_is_final() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"a message of nobody".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[NOT_KEPT, NOT_KEPT, Step::Opens]);
    let (directory, asked) = CountingDirectory::answering(|| Ok(()));
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens.clone()))
        .with_directory(directory);

    let returned = receiver.poll().await.unwrap();

    assert!(returned.is_none(), "refused again after the fetch");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(opens.times_given(&blob), 2, "never a third route");
    // The refusal is permanent: the blob is confirmed and the node drops it.
    assert_eq!(node.held(BlobSource::Mailbox), Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn one_receive_fetch_per_open() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (first, second) = (b"first".to_vec(), b"second".to_vec());
    node.put(BlobSource::Mailbox, first.clone());
    node.put(BlobSource::Mailbox, second.clone());
    let opens = ScriptedOpens::default();
    opens.script(&first, &[NOT_KEPT, NOT_KEPT]);
    opens.script(&second, &[NOT_KEPT, Step::Opens]);
    // A fetch that fails counts: the first answer is a transport failure.
    let (directory, asked) = CountingDirectory::answering(unreachable_node);
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens.clone()))
        .with_directory(directory);

    receiver.poll().await.unwrap();
    receiver.poll().await.unwrap();

    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "a second unknown sender: no fetch"
    );
    assert_eq!(
        opens.times_given(&first),
        1,
        "a failed fetch opens nothing again"
    );
    assert_eq!(opens.times_given(&second), 1, "refused, no second route");
}

#[tokio::test]
async fn a_blob_refused_in_a_receiver_with_no_directory_connection_stands() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"a sibling message".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[NOT_KEPT, Step::Opens]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));

    let returned = receiver.poll().await.unwrap();

    assert!(returned.is_none());
    assert_eq!(opens.times_given(&blob), 1);
}

#[tokio::test]
async fn every_other_own_refusal_triggers_no_fetch() {
    let refusals: [Step; 3] = [
        Step::Refuses(|| ReceiveError::OwnKeyForeignClaim),
        Step::Refuses(|| ReceiveError::NoActiveHolder),
        Step::Refuses(|| ReceiveError::NoHeldPrekeys),
    ];
    for refusal in refusals {
        let fixture = Fixture::new();
        let node = Node::default();
        let blob = b"a refused message".to_vec();
        node.put(BlobSource::Mailbox, blob.clone());
        let opens = ScriptedOpens::default();
        opens.script(&blob, &[refusal, Step::Opens]);
        let (directory, asked) = CountingDirectory::answering(|| Ok(()));
        let mut receiver = fixture
            .receiver_opening(&node, Box::new(opens.clone()))
            .with_directory(directory);

        receiver.poll().await.unwrap();

        assert_eq!(asked.load(Ordering::SeqCst), 0, "no fetch");
        assert_eq!(opens.times_given(&blob), 1, "no second route");
    }
}

#[tokio::test]
async fn a_poisoned_state_fetches_nothing() {
    let fixture = Fixture::new();
    fixture.scene.profile.poison_lists_fetched_for_a_test();
    let node = Node::default();
    let blob = b"a sibling message".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[NOT_KEPT, Step::Opens]);
    let (directory, asked) = CountingDirectory::answering(|| Ok(()));
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens.clone()))
        .with_directory(directory);

    let returned = receiver.poll().await.unwrap();

    assert!(returned.is_none(), "fail closed: the refusal stands");
    assert_eq!(asked.load(Ordering::SeqCst), 0, "no node is asked");
    assert_eq!(opens.times_given(&blob), 1);
}
