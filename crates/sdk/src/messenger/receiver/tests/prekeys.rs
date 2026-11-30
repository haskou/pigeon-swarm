// SPDX-License-Identifier: AGPL-3.0-only
//! The prekey step of the receiver (`prekeys.rs`): once per receiver, after a
//! round that read both sources and handled no blob, never in a linking-only
//! round, and never a reason for a poll to fail. A real profile; the class N
//! connection is a double that counts the refills it is asked for. What a refill
//! sends and what the custody step stamps and wipes is tested with the profile
//! (`profile/pending_publication`).

use std::{
    future::{Future, ready},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_crypto::clock::Clock;
use pigeon_proto::identity_records::NetworkId;

use super::doubles::{Fixture, Node, ScriptedOpens, no_refill};
use crate::{
    error::SdkError,
    own_recheck::OwnListLearner,
    profile::{
        Profile, ProfileError, StoredRecord,
        devices::grants::{gate::HeldGrant, receive::HeldGrantConfirmer},
        pending_publication::{
            Attempt, RefillError, RotationError, ledgered_ids, plant_published_node, retired_ids,
        },
    },
};

/// A class N connection that counts its refills and fails each with `fault`
/// builds, or does them when it is `None`.
struct CountingRefills {
    asked: Arc<AtomicUsize>,
    fault: Option<fn() -> RefillError>,
    /// What the attempt it returns says about a batch reaching the node.
    reached: bool,
    /// The steps it was asked for, in order, when a test reads the order.
    steps: Option<Steps>,
    /// The error each static step it is asked for ends with, if any.
    static_fault: Option<fn() -> RotationError>,
}

/// The steps one class N connection was asked for, in order: `static` or
/// `refill`, each with whether the custody step had already stamped the silent
/// node of the profile when it was asked (the stamp moves its keys to the
/// retired list).
#[derive(Clone, Default)]
struct Steps(Arc<Mutex<Vec<String>>>);

impl Steps {
    fn record(&self, step: &str, profile: &Profile) {
        let when = if retired_ids(profile).is_empty() {
            "before"
        } else {
            "after"
        };
        self.0
            .lock()
            .unwrap()
            .push(format!("{step} {when} the stamp"));
    }

    fn taken(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl CountingRefills {
    fn answering(fault: Option<fn() -> RefillError>) -> (Box<Self>, Arc<AtomicUsize>) {
        Self::reaching(fault, false)
    }

    /// As [`Self::answering`], and every attempt says `reached`.
    fn reaching(
        fault: Option<fn() -> RefillError>,
        reached: bool,
    ) -> (Box<Self>, Arc<AtomicUsize>) {
        let asked = Arc::new(AtomicUsize::new(0));
        let directory = Box::new(Self {
            asked: Arc::clone(&asked),
            fault,
            reached,
            steps: None,
            static_fault: None,
        });
        (directory, asked)
    }

    /// A connection that records the order of its steps, says its refill reached
    /// the node (so the custody step stamps) and ends each static step with
    /// `static_fault`, if any.
    fn recording(static_fault: Option<fn() -> RotationError>) -> (Box<Self>, Steps) {
        let steps = Steps::default();
        let (mut directory, _) = Self::reaching(None, true);
        directory.steps = Some(steps.clone());
        directory.static_fault = static_fault;
        (directory, steps)
    }
}

impl OwnListLearner for CountingRefills {
    fn learn_own_list<'call>(
        &'call mut self,
        _profile: &'call Profile,
        _account: &'call Account,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        Box::pin(ready(Ok(())))
    }
}

impl HeldGrantConfirmer for CountingRefills {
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
        profile: &'call Profile,
        _network: &'call NetworkId,
    ) -> Pin<Box<dyn Future<Output = Attempt> + 'call>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if let Some(steps) = &self.steps {
            steps.record("refill", profile);
        }
        let mut attempt = no_refill();
        attempt.reached = self.reached;
        if let Some(fault) = self.fault {
            attempt.result = Err(fault());
        }
        Box::pin(ready(attempt))
    }

    fn keep_static_prekeys<'call>(
        &'call mut self,
        profile: &'call Profile,
    ) -> Pin<Box<dyn Future<Output = Result<(), RotationError>> + 'call>> {
        if let Some(steps) = &self.steps {
            steps.record("static", profile);
        }
        Box::pin(ready(
            self.static_fault.map_or(Ok(()), |fault| Err(fault())),
        ))
    }
}

fn node_fault() -> RefillError {
    RefillError::SequenceContended
}

#[tokio::test]
async fn the_step_runs_once_after_the_first_round_that_read_both_sources() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (directory, asked) = CountingRefills::answering(None);
    let mut receiver = fixture.receiver(&node).with_directory(directory);
    assert_eq!(asked.load(Ordering::SeqCst), 0, "nothing at open");

    assert!(receiver.poll().await.unwrap().is_none());
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert!(receiver.poll().await.unwrap().is_none());

    assert_eq!(asked.load(Ordering::SeqCst), 1, "once per receiver");
}

#[tokio::test]
async fn a_round_that_hands_out_a_blob_waits_for_the_round_that_does_not() {
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        let fixture = Fixture::new();
        let node = Node::default();
        node.put(source, b"a message".to_vec());
        let (directory, asked) = CountingRefills::answering(None);
        let mut receiver = fixture
            .receiver_opening(&node, Box::new(ScriptedOpens::default()))
            .with_directory(directory);

        let first = receiver.poll().await.unwrap();

        assert!(first.is_some());
        assert_eq!(asked.load(Ordering::SeqCst), 0, "{source:?}: blob first");
        receiver.confirm_delivered().await.unwrap();
        assert!(receiver.poll().await.unwrap().is_none());
        assert_eq!(asked.load(Ordering::SeqCst), 1, "{source:?}: then the step");
    }
}

#[tokio::test]
async fn a_linking_only_round_never_runs_the_step() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (directory, asked) = CountingRefills::answering(None);
    let mut receiver = fixture.receiver(&node).with_directory(directory);

    assert!(receiver.poll_linking().await.unwrap().is_none());
    assert_eq!(asked.load(Ordering::SeqCst), 0);

    assert!(receiver.poll().await.unwrap().is_none());
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_refill_that_fails_does_not_fail_the_poll_and_is_not_repeated() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (directory, asked) = CountingRefills::answering(Some(node_fault));
    let mut receiver = fixture.receiver(&node).with_directory(directory);

    assert!(receiver.poll().await.unwrap().is_none());
    assert!(receiver.poll().await.unwrap().is_none());

    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_receiver_with_no_directory_connection_runs_the_step_without_a_refill() {
    let fixture = Fixture::new();
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);

    assert!(receiver.poll().await.unwrap().is_none());
}

/// What a double connection does when asked for a refill: the fault it fails
/// with, if any, and whether it says a batch reached the node.
type Refill = (Option<fn() -> RefillError>, bool);

/// The keys the planted node took.
const PLANTED: usize = 20;

/// A fixture whose profile holds a node of the public network that took a batch
/// of [`PLANTED`] keys and has been silent for 31 days: the custody step stamps its keys,
/// which moves them from the ledger to the retired list. Returns the ids.
fn silent_node_fixture() -> (Fixture, Vec<u32>) {
    let fixture = Fixture::new();
    let ids = plant_published_node(&fixture.scene.profile, PLANTED);
    fixture.scene.clock.advance(Duration::from_hours(31 * 24));
    (fixture, ids)
}

/// The ids still in the ledger and the ids on the retired list after one poll
/// of a receiver of the public network whose refill is `refill`.
async fn custody_after_one_poll(refill: Option<Refill>) -> (Vec<u32>, Vec<u32>) {
    let (fixture, _) = silent_node_fixture();
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);
    if let Some((fault, reached)) = refill {
        receiver = receiver.with_directory(CountingRefills::reaching(fault, reached).0);
    }
    assert!(receiver.poll().await.unwrap().is_none());
    (
        ledgered_ids(&fixture.scene.profile),
        retired_ids(&fixture.scene.profile),
    )
}

/// What the custody step did to the planted silent node: stamped it, or not.
async fn assert_stamped(refill: Option<Refill>, stamped: bool, why: &str) {
    let (ledgered, retired) = custody_after_one_poll(refill).await;
    if stamped {
        assert_eq!(ledgered, Vec::<u32>::new(), "{why}: nothing stays listed");
        assert_eq!(retired.len(), PLANTED, "{why}: every key is retired");
    } else {
        assert_eq!(retired, Vec::<u32>::new(), "{why}: nothing is retired");
        assert_eq!(ledgered.len(), PLANTED, "{why}: every key stays");
    }
}

#[tokio::test]
async fn the_step_stamps_the_silent_node_of_its_mailbox_network_when_a_batch_reached_a_node() {
    assert_stamped(Some((None, true)), true, "a batch reached the node").await;
}

#[tokio::test]
async fn the_step_stamps_nothing_when_no_batch_left() {
    assert_stamped(Some((None, false)), false, "no batch left").await;
    assert_stamped(None, false, "no directory connection: nothing was sent").await;
}

#[tokio::test]
async fn a_failed_refill_that_reached_the_node_still_stamps_and_one_that_did_not_does_not() {
    assert_stamped(
        Some((Some(node_fault), true)),
        true,
        "a refusal or a timeout is a node that was reached",
    )
    .await;
    assert_stamped(
        Some((Some(node_fault), false)),
        false,
        "a refill that failed before the wire reached nothing",
    )
    .await;
}

// ---- the static prekey step (spec 3.2.1 rows P1 to P5; ADR 0014 section 2.6.1) ----

#[tokio::test]
async fn the_static_step_runs_once_per_receiver_after_both_reads_and_before_the_refill_and_the_settle()
 {
    let (fixture, planted) = silent_node_fixture();
    let node = Node::default();
    let (directory, steps) = CountingRefills::recording(None);
    let mut receiver = fixture.receiver(&node).with_directory(directory);
    assert_eq!(steps.taken(), Vec::<String>::new(), "nothing at open");

    assert!(receiver.poll().await.unwrap().is_none());

    assert_eq!(
        steps.taken(),
        ["static before the stamp", "refill before the stamp"],
        "the static step first, then the refill, both before the settle"
    );
    assert_eq!(
        retired_ids(&fixture.scene.profile).len(),
        planted.len(),
        "then the settle stamped the silent node"
    );
    assert!(receiver.poll().await.unwrap().is_none());
    assert_eq!(steps.taken().len(), 2, "once per receiver");
}

#[tokio::test]
async fn a_round_that_hands_out_a_blob_runs_no_static_step_until_the_round_that_does_not() {
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        let (fixture, _) = silent_node_fixture();
        let node = Node::default();
        node.put(source, b"a message".to_vec());
        let (directory, steps) = CountingRefills::recording(None);
        let mut receiver = fixture
            .receiver_opening(&node, Box::new(ScriptedOpens::default()))
            .with_directory(directory);

        assert!(receiver.poll().await.unwrap().is_some());
        assert_eq!(
            steps.taken(),
            Vec::<String>::new(),
            "{source:?}: blob first"
        );
        receiver.confirm_delivered().await.unwrap();
        assert!(receiver.poll().await.unwrap().is_none());

        assert_eq!(
            steps.taken().first().map(String::as_str),
            Some("static before the stamp"),
            "{source:?}: then the static step"
        );
    }
}

#[tokio::test]
async fn a_linking_only_round_never_runs_the_static_step() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (directory, steps) = CountingRefills::recording(None);
    let mut receiver = fixture.receiver(&node).with_directory(directory);

    assert!(receiver.poll_linking().await.unwrap().is_none());
    assert_eq!(steps.taken(), Vec::<String>::new());

    assert!(receiver.poll().await.unwrap().is_none());
    assert_eq!(steps.taken().len(), 2, "the static step and the refill");
}

fn damaged_record() -> RotationError {
    RotationError::Profile(ProfileError::StoredRecordMalformed(
        StoredRecord::RotationRecord,
    ))
}

#[tokio::test]
async fn a_failed_static_step_does_not_fail_the_poll_and_the_refill_and_the_settle_still_run() {
    let (fixture, planted) = silent_node_fixture();
    let node = Node::default();
    let (directory, steps) = CountingRefills::recording(Some(damaged_record));
    let mut receiver = fixture.receiver(&node).with_directory(directory);

    assert!(receiver.poll().await.unwrap().is_none());
    assert!(receiver.poll().await.unwrap().is_none());

    assert_eq!(
        steps.taken(),
        ["static before the stamp", "refill before the stamp"],
        "an error of the static step is not repeated and stops nothing after it"
    );
    assert_eq!(
        retired_ids(&fixture.scene.profile).len(),
        planted.len(),
        "and the settle still ran"
    );
}

#[tokio::test]
async fn every_receiver_runs_the_static_step_on_its_own_class_n_connection_once() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (first_directory, first) = CountingRefills::recording(None);
    let (second_directory, second) = CountingRefills::recording(None);
    let mut first_receiver = fixture.receiver(&node).with_directory(first_directory);
    let mut second_receiver = fixture.receiver(&node).with_directory(second_directory);

    assert!(first_receiver.poll().await.unwrap().is_none());
    assert_eq!(first.taken().len(), 2);
    assert_eq!(
        second.taken(),
        Vec::<String>::new(),
        "not on another connection"
    );
    assert!(second_receiver.poll().await.unwrap().is_none());
    assert!(first_receiver.poll().await.unwrap().is_none());

    for steps in [first, second] {
        let statics = steps
            .taken()
            .iter()
            .filter(|step| step.starts_with("static"))
            .count();
        assert_eq!(statics, 1, "one static step on each connection");
    }
}
