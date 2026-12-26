// SPDX-License-Identifier: AGPL-3.0-only
//! The prekey step of the receiver (`prekeys.rs`): in the first round that
//! handed out no blob and then once a day, never in a linking-only round, and
//! never a reason for a poll to fail. A real profile; the class N connection is a
//! double that counts the refills it is asked for. What a refill sends and what
//! the custody step stamps is tested with the profile
//! (`profile/pending_publication`), and the wipes in `prekey_wipe`.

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
use pigeon_proto::identity_records::NetworkId;

use super::doubles::{Fixture, Node, ScriptedOpens};
use crate::{
    error::SdkError,
    own_recheck::OwnListLearner,
    profile::{
        PrekeyStep, Profile, ReceiverDirectory,
        devices::grants::receive::PrekeyUpkeep,
        pending_publication::{ledgered_ids, plant_published_node, retired_ids},
        prekeys::planted::retired_pair,
    },
};

/// A class N connection that counts its refills, each of which ends as `end` says.
pub(super) struct CountingRefills {
    asked: Arc<AtomicUsize>,
    end: StepEnd,
    /// The steps it was asked for, in order, when a test reads the order.
    steps: Option<Steps>,
}

/// How a step of the double ends.
#[derive(Clone, Copy, Default)]
struct StepEnd {
    /// A batch was handed to the connection of the node.
    reached: bool,
    /// A request had no answer.
    unanswered: bool,
}

/// The steps one class N connection was asked for, in order: `static` or
/// `refill`, each with whether the custody step had already stamped the silent
/// node of the profile when it was asked (the stamp moves its keys to the
/// retired list).
#[derive(Clone, Default)]
pub(super) struct Steps {
    taken: Arc<Mutex<Vec<String>>>,
    /// Whether the profile held a retired pair when each static step was asked.
    pairs_held: Arc<Mutex<Vec<bool>>>,
}

impl Steps {
    fn record(&self, step: &str, profile: &Profile) {
        let when = if retired_ids(profile).is_empty() {
            "before"
        } else {
            "after"
        };
        self.taken
            .lock()
            .unwrap()
            .push(format!("{step} {when} the stamp"));
        if step == "static" {
            let held = retired_pair(profile).is_some();
            self.pairs_held.lock().unwrap().push(held);
        }
    }

    pub(super) fn taken(&self) -> Vec<String> {
        self.taken.lock().unwrap().clone()
    }

    pub(super) fn pairs_held(&self) -> Vec<bool> {
        self.pairs_held.lock().unwrap().clone()
    }
}

impl CountingRefills {
    fn ending(end: StepEnd) -> (Box<Self>, Arc<AtomicUsize>) {
        let asked = Arc::new(AtomicUsize::new(0));
        let directory = Box::new(Self {
            asked: Arc::clone(&asked),
            end,
            steps: None,
        });
        (directory, asked)
    }

    /// A connection that records the order of its steps and says its refill
    /// reached the node (so the custody step stamps).
    pub(super) fn recording() -> (Box<Self>, Steps) {
        let steps = Steps::default();
        let (mut directory, _) = Self::ending(StepEnd {
            reached: true,
            ..StepEnd::default()
        });
        directory.steps = Some(steps.clone());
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

impl ReceiverDirectory for CountingRefills {
    fn prekeys(&mut self) -> Option<&mut dyn PrekeyUpkeep> {
        Some(self)
    }
}

impl PrekeyUpkeep for CountingRefills {
    fn keep_prekeys<'call>(
        &'call mut self,
        profile: &'call Profile,
        _network: &'call NetworkId,
        step: &'call mut PrekeyStep,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>> {
        if let Some(steps) = &self.steps {
            steps.record("static", profile);
        }
        self.asked.fetch_add(1, Ordering::SeqCst);
        if let Some(steps) = &self.steps {
            steps.record("refill", profile);
        }
        *step = PrekeyStep::ended_for_a_test(self.end.reached, self.end.unanswered);
        Box::pin(ready(()))
    }
}

#[tokio::test]
async fn the_step_runs_once_after_the_first_round_that_read_both_sources() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (directory, asked) = CountingRefills::ending(StepEnd::default());
    let mut receiver = fixture.receiver(&node).with_directory(directory);
    assert_eq!(asked.load(Ordering::SeqCst), 0, "nothing at open");

    assert!(receiver.poll().await.unwrap().is_none());
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert!(receiver.poll().await.unwrap().is_none());

    assert_eq!(asked.load(Ordering::SeqCst), 1, "not in the next round");
}

#[tokio::test]
async fn the_step_runs_once_in_each_period_of_24_hours_however_many_rounds_there_are() {
    const DAY: Duration = Duration::from_hours(24);
    const SECOND: Duration = Duration::from_secs(1);
    let fixture = Fixture::new();
    let clock = &fixture.scene.clock;
    let node = Node::default();
    let (directory, asked) = CountingRefills::ending(StepEnd::default());
    let mut receiver = fixture.receiver(&node).with_directory(directory);
    let almost = DAY.checked_sub(SECOND).unwrap();

    // How far the clock goes on before the rounds, and how many steps ran after them.
    for (forward, steps) in [
        (Duration::ZERO, 1),
        (almost, 1),
        (SECOND, 2),
        (almost, 2),
        (SECOND, 3),
        (DAY + SECOND, 4),
        (almost, 4),
        (DAY * 5, 5),
    ] {
        clock.advance(forward);
        for _ in 0..3 {
            assert!(receiver.poll().await.unwrap().is_none());
        }
        assert_eq!(asked.load(Ordering::SeqCst), steps, "after {forward:?}");
    }

    clock.set_back(DAY * 2);
    for _ in 0..3 {
        assert!(receiver.poll().await.unwrap().is_none());
    }
    assert_eq!(asked.load(Ordering::SeqCst), 6, "a clock set back runs one");
}

#[tokio::test]
async fn a_round_that_hands_out_a_blob_waits_for_the_round_that_does_not() {
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        let fixture = Fixture::new();
        let node = Node::default();
        node.put(source, b"a message".to_vec());
        let (directory, asked) = CountingRefills::ending(StepEnd::default());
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
    let (directory, asked) = CountingRefills::ending(StepEnd::default());
    let mut receiver = fixture.receiver(&node).with_directory(directory);

    assert!(receiver.poll_linking().await.unwrap().is_none());
    assert_eq!(asked.load(Ordering::SeqCst), 0);

    assert!(receiver.poll().await.unwrap().is_none());
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_step_that_no_node_answered_does_not_fail_the_poll_and_is_made_again_after_an_hour() {
    const ALMOST_AN_HOUR: Duration = Duration::from_secs(3599);
    let fixture = Fixture::new();
    let node = Node::default();
    let (directory, asked) = CountingRefills::ending(StepEnd {
        unanswered: true,
        ..StepEnd::default()
    });
    let mut receiver = fixture.receiver(&node).with_directory(directory);

    for (forward, steps) in [
        (Duration::ZERO, 1),
        (ALMOST_AN_HOUR, 1),
        (Duration::from_secs(1), 2),
        (ALMOST_AN_HOUR, 2),
    ] {
        fixture.scene.clock.advance(forward);
        for _ in 0..2 {
            assert!(receiver.poll().await.unwrap().is_none());
        }
        assert_eq!(asked.load(Ordering::SeqCst), steps, "after {forward:?}");
    }
}

#[tokio::test]
async fn a_receiver_with_no_directory_connection_runs_the_step_without_a_refill() {
    let fixture = Fixture::new();
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);

    assert!(receiver.poll().await.unwrap().is_none());
}

/// A step whose batch reached the node.
const REACHED: StepEnd = StepEnd {
    reached: true,
    unanswered: false,
};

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
/// of a receiver of the public network whose prekey step ends as `end`.
async fn custody_after_one_poll(end: Option<StepEnd>) -> (Vec<u32>, Vec<u32>) {
    let (fixture, _) = silent_node_fixture();
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);
    if let Some(end) = end {
        receiver = receiver.with_directory(CountingRefills::ending(end).0);
    }
    assert!(receiver.poll().await.unwrap().is_none());
    (
        ledgered_ids(&fixture.scene.profile),
        retired_ids(&fixture.scene.profile),
    )
}

/// What the custody step did to the planted silent node: stamped it, or not.
async fn assert_stamped(end: Option<StepEnd>, stamped: bool, why: &str) {
    let (ledgered, retired) = custody_after_one_poll(end).await;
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
    assert_stamped(Some(REACHED), true, "a batch reached the node").await;
}

#[tokio::test]
async fn the_step_stamps_nothing_when_no_batch_left() {
    assert_stamped(Some(StepEnd::default()), false, "no batch left").await;
    assert_stamped(None, false, "no directory connection: nothing was sent").await;
}

#[tokio::test]
async fn a_failed_refill_that_reached_the_node_still_stamps_and_one_that_did_not_does_not() {
    assert_stamped(
        Some(StepEnd {
            unanswered: true,
            ..REACHED
        }),
        true,
        "a timeout is a node that was reached",
    )
    .await;
    assert_stamped(
        Some(StepEnd {
            unanswered: true,
            ..StepEnd::default()
        }),
        false,
        "a refill that failed before the wire reached nothing",
    )
    .await;
}

// ---- the static prekey step (spec 3.2.1 rows P1 to P4; ADR 0014 section 2.6.1) ----
//
// The double stands in for `Profile::keep_prekeys`, so these tests prove when the
// receiver asks for the entry and that its steps run before the settle. That the
// entry runs the static step before the refill, and that a failed static step
// stops nothing, is proven at the entry itself
// (`profile::prekeys::rotation::tests::record`).

#[tokio::test]
async fn the_static_step_runs_once_after_both_reads_and_before_the_refill_and_the_settle() {
    let (fixture, planted) = silent_node_fixture();
    let node = Node::default();
    let (directory, steps) = CountingRefills::recording();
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
    assert_eq!(steps.taken().len(), 2, "not in the next round");
}

#[tokio::test]
async fn a_round_that_hands_out_a_blob_runs_no_static_step_until_the_round_that_does_not() {
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        let (fixture, _) = silent_node_fixture();
        let node = Node::default();
        node.put(source, b"a message".to_vec());
        let (directory, steps) = CountingRefills::recording();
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
    let (directory, steps) = CountingRefills::recording();
    let mut receiver = fixture.receiver(&node).with_directory(directory);

    assert!(receiver.poll_linking().await.unwrap().is_none());
    assert_eq!(steps.taken(), Vec::<String>::new());

    assert!(receiver.poll().await.unwrap().is_none());
    assert_eq!(steps.taken().len(), 2, "the static step and the refill");
}

#[tokio::test]
async fn a_failed_static_step_does_not_fail_the_poll_and_the_refill_and_the_settle_still_run() {
    // The failure itself is injected at the entry (see the note above): here the
    // receiver side of the rule, a poll that stays Ok, asks once and settles.
    let (fixture, planted) = silent_node_fixture();
    let node = Node::default();
    let (directory, steps) = CountingRefills::recording();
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
    let (first_directory, first) = CountingRefills::recording();
    let (second_directory, second) = CountingRefills::recording();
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
