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
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_crypto::clock::Clock;
use pigeon_proto::identity_records::NetworkId;

use super::doubles::{Fixture, Node, ScriptedOpens, no_refill};
use crate::profile::pending_publication::take_settled_calls;
use crate::{
    error::SdkError,
    own_recheck::OwnListLearner,
    profile::{
        Profile,
        devices::grants::{gate::HeldGrant, receive::HeldGrantConfirmer},
        pending_publication::{Attempt, RefillError},
    },
};

/// A class N connection that counts its refills and fails each with `fault`
/// builds, or does them when it is `None`.
struct CountingRefills {
    asked: Arc<AtomicUsize>,
    fault: Option<fn() -> RefillError>,
    /// What the attempt it returns says about a batch reaching the node.
    reached: bool,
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
        });
        (directory, asked)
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
        _profile: &'call Profile,
        _network: &'call NetworkId,
    ) -> Pin<Box<dyn Future<Output = Attempt> + 'call>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let mut attempt = no_refill();
        attempt.reached = self.reached;
        if let Some(fault) = self.fault {
            attempt.result = Err(fault());
        }
        Box::pin(ready(attempt))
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

/// What the step of a receiver of the public network handed to
/// `Profile::settle_prekey_custody`: the network of its mailbox and whether
/// the refill reached a node.
async fn settled_after_one_poll(refill: Option<Refill>) -> Vec<(Vec<u8>, bool)> {
    let fixture = Fixture::new();
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);
    if let Some((fault, reached)) = refill {
        receiver = receiver.with_directory(CountingRefills::reaching(fault, reached).0);
    }
    let _ = take_settled_calls();
    assert!(receiver.poll().await.unwrap().is_none());
    take_settled_calls()
}

#[tokio::test]
async fn the_step_settles_the_custody_of_its_mailbox_network_once() {
    let public = b"public".to_vec();
    assert_eq!(
        settled_after_one_poll(Some((None, true))).await,
        vec![(public.clone(), true)],
        "a batch reached the node"
    );
    assert_eq!(
        settled_after_one_poll(Some((None, false))).await,
        vec![(public.clone(), false)],
        "no batch left"
    );
    assert_eq!(
        settled_after_one_poll(None).await,
        vec![(public.clone(), false)],
        "no directory connection: nothing was sent"
    );
}

#[tokio::test]
async fn a_failed_refill_that_reached_the_node_still_says_so_and_one_that_did_not_does_not() {
    let public = b"public".to_vec();
    assert_eq!(
        settled_after_one_poll(Some((Some(node_fault), true))).await,
        vec![(public.clone(), true)],
        "a refusal or a timeout is a node that was reached"
    );
    assert_eq!(
        settled_after_one_poll(Some((Some(node_fault), false))).await,
        vec![(public, false)],
        "a refill that failed before the wire reached nothing"
    );
}
