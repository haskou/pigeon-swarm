// SPDX-License-Identifier: AGPL-3.0-only
//! The one fetch of the own list that a refused sibling message triggers (spec section 3.10.4 point
//! 4): the receiver asks its class N directory connection once per profile open, marks the try
//! when the fetch has an end, and opens the blob once more. The refusals the fetch could not change
//! trigger nothing. A real profile and a scripted handler that refuses with the variant under test;
//! the directory is a double that counts what it was asked and adopts nothing (the adoption is the
//! test of `own_adoption`).

use std::{
    future::{Future, ready},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_crypto::clock::{Timer as _, TimerSleep};
use pigeon_platform::{clock::SystemClock, monotonic::ManualMonotonicClock, timer::TokioTimer};

use super::{
    doubles::{Fixture, Node, ScriptedOpens, Step, text_of},
    reads::{SECOND, WINDOW, quiet_window},
};
use crate::{
    error::{SdkError, TransportError},
    linking::{ExistingDevice, OwnLinking},
    own_recheck::OwnListLearner,
    profile::{Profile, ReceiveError, ReceiverDirectory},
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

/// The fetch of the own list is the only duty this double drives.
impl ReceiverDirectory for CountingDirectory {}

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

/// A connection on which the own list takes 3 s, more than one window of the application. A fetch
/// that a call left out goes on.
struct SlowList {
    asked: Arc<AtomicUsize>,
    out: Option<TimerSleep>,
}

impl OwnListLearner for SlowList {
    fn learn_own_list<'call>(
        &'call mut self,
        _profile: &'call Profile,
        _account: &'call Account,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        Box::pin(async {
            let answer = self.out.get_or_insert_with(|| {
                self.asked.fetch_add(1, Ordering::SeqCst);
                TokioTimer.sleep(Duration::from_secs(3))
            });
            answer.await;
            self.out = None;
            Ok(())
        })
    }
}

impl ReceiverDirectory for SlowList {
    fn forget_request(&mut self) {
        self.out = None;
    }
}

#[tokio::test(start_paused = true)]
async fn a_sibling_message_stays_at_the_node_until_the_fetch_of_the_own_list_has_an_end() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let blob = b"a sibling message".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[NOT_KEPT, Step::Opens]);
    let asked = Arc::new(AtomicUsize::new(0));
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens.clone()))
        .with_directory(Box::new(SlowList {
            asked: Arc::clone(&asked),
            out: None,
        }));

    quiet_window(&mut receiver).await;
    assert_eq!(node.held(BlobSource::Mailbox).len(), 1, "it waits");
    let came = receiver.receive(WINDOW, SECOND).await;

    assert_eq!(text_of(came.ok()), blob);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "one fetch");
    assert_eq!(opens.times_given(&blob), 2);
}

#[tokio::test(start_paused = true)]
async fn a_fetch_of_the_own_list_that_went_with_its_receiver_is_made_again_by_the_next_one() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let blob = b"a sibling message".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[NOT_KEPT, NOT_KEPT, Step::Opens]);
    let asked = Arc::new(AtomicUsize::new(0));
    let receiver = || {
        fixture
            .receiver_opening(&node, Box::new(opens.clone()))
            .with_directory(Box::new(SlowList {
                asked: Arc::clone(&asked),
                out: None,
            }))
    };

    let mut first = receiver();
    quiet_window(&mut first).await;
    drop(first);
    let mut second = receiver();
    quiet_window(&mut second).await;
    let came = second.receive(WINDOW, SECOND).await;

    assert_eq!(text_of(came.ok()), blob);
    assert_eq!(asked.load(Ordering::SeqCst), 2, "the try was left");
}

/// The clock of the limits counts the sleep of the computer, in which nobody could take the answer.
#[tokio::test(start_paused = true)]
async fn a_sibling_message_is_opened_after_a_sleep_in_the_fetch_of_the_own_list() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let blob = b"a sibling message".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[NOT_KEPT, Step::Opens]);
    let asked = Arc::new(AtomicUsize::new(0));
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens.clone()))
        .with_directory(Box::new(SlowList {
            asked: Arc::clone(&asked),
            out: None,
        }));
    let clock = ManualMonotonicClock::stopped();
    receiver.linking = OwnLinking::of_device(ExistingDevice::new(
        Arc::new(SystemClock),
        Arc::new(clock.clone()),
    ));
    quiet_window(&mut receiver).await;

    clock.advance(Duration::from_mins(3));
    assert!(receiver.poll().await.unwrap().is_none(), "it waits");
    assert_eq!(asked.load(Ordering::SeqCst), 2, "asked again");
    assert_eq!(node.held(BlobSource::Mailbox).len(), 1, "not refused");
    TokioTimer.sleep(Duration::from_secs(3)).await;
    let came = receiver.poll().await.unwrap();

    assert_eq!(text_of(came), blob);
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}
