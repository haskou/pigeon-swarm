// SPDX-License-Identifier: AGPL-3.0-only
//! The R3 fetch against a scripted source: the list is asked for once, for the
//! account it names, and its bytes arrive unchanged.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use pigeon_crypto::account::AccountId;
use pigeon_crypto::mothers::{self, Account};

use pigeon_crypto::identity_records::{device_list::DeviceSet, fetched::AskedNodes};

use super::{DeviceListSource, RotationSource, fetch_every_answer, fetch_for_r3};

/// A source that answers every request with `answer` and records the accounts
/// it was asked for.
struct Scripted {
    answer: Result<Vec<u8>, &'static str>,
    asked: Vec<AccountId>,
}

impl DeviceListSource for Scripted {
    type Error = &'static str;

    fn fetch_device_list(
        &mut self,
        account_id: &AccountId,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> {
        self.asked.push(*account_id);
        std::future::ready(self.answer.clone())
    }
}

/// Runs `future`, which never waits, to its end.
fn ready<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("the scripted source never waits"),
    }
}

/// The account of a fixed test seed.
fn account() -> AccountId {
    *Account::of(mothers::provisioning_a()).keys().account_id()
}

#[test]
fn the_fetch_asks_once_for_the_account_and_returns_the_served_bytes_for_it() {
    let mut source = Scripted {
        answer: Ok(vec![1, 2, 3]),
        asked: Vec::new(),
    };
    let fetched = ready(fetch_for_r3(&mut source, &account())).expect("served");
    assert_eq!(source.asked, [account()]);
    assert_eq!(fetched.bytes(), [1, 2, 3]);
    assert_eq!(fetched.account_id(), &account());
}

#[test]
fn a_failed_request_returns_the_error_of_the_source_and_no_list() {
    let mut source = Scripted {
        answer: Err("offline"),
        asked: Vec::new(),
    };
    let failed = ready(fetch_for_r3(&mut source, &account()));
    assert_eq!(failed.err(), Some("offline"));
    assert_eq!(source.asked.len(), 1);
}

/// A rotation of nodes that each answer from a script, and the order in which
/// they were asked.
struct Nodes {
    scripts: Vec<Result<Vec<u8>, &'static str>>,
    asked: Vec<usize>,
}

impl Nodes {
    fn answering(scripts: Vec<Result<Vec<u8>, &'static str>>) -> Self {
        Self {
            scripts,
            asked: Vec::new(),
        }
    }
}

impl RotationSource for Nodes {
    type Error = &'static str;

    fn node_count(&self) -> usize {
        self.scripts.len()
    }

    fn fetch_device_list(
        &mut self,
        node: usize,
        _account_id: &AccountId,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> {
        self.asked.push(node);
        std::future::ready(self.scripts[node].clone())
    }
}

#[test]
fn the_rotation_asks_every_node_once_in_order_and_a_failed_node_gives_no_answer() {
    let mut nodes = Nodes::answering(vec![Ok(vec![1]), Err("offline"), Ok(vec![3])]);
    let answers = ready(fetch_every_answer(&mut nodes, &account(), || false)).expect("made");
    assert_eq!(nodes.asked, [0, 1, 2]);
    assert_eq!(answers.len(), 2);
    assert_eq!(answers.asked(), AskedNodes::Every);
    assert_eq!(answers.account_id(), &account());
}

#[test]
fn a_stop_before_a_node_ends_the_rotation_and_says_so() {
    let mut nodes = Nodes::answering(vec![Ok(vec![1]), Ok(vec![2]), Ok(vec![3])]);
    let mut checks = 0;
    let answers = ready(fetch_every_answer(&mut nodes, &account(), || {
        checks += 1;
        checks > 1
    }))
    .expect("made");
    assert_eq!(nodes.asked, [0], "the stop is read before each node");
    assert_eq!(answers.len(), 1);
    assert_eq!(answers.asked(), AskedNodes::StoppedEarly);
}

#[test]
fn a_stop_before_the_first_node_asks_nobody() {
    let mut nodes = Nodes::answering(vec![Ok(vec![1])]);
    let answers = ready(fetch_every_answer(&mut nodes, &account(), || true)).expect("made");
    assert_eq!(nodes.asked, Vec::<usize>::new());
    assert!(answers.is_empty());
    assert_eq!(answers.asked(), AskedNodes::StoppedEarly);
}

#[test]
fn a_rotation_of_no_node_is_an_empty_set_that_asked_every_node() {
    let mut nodes = Nodes::answering(Vec::new());
    let answers = ready(fetch_every_answer(&mut nodes, &account(), || true)).expect("made");
    assert!(answers.is_empty());
    assert_eq!(answers.asked(), AskedNodes::Every);
}

#[test]
fn a_node_that_serves_the_bytes_of_another_account_is_still_an_answer() {
    // The loop keeps what a node served; the decision refuses it.
    let other = Account::of(mothers::provisioning_b());
    let theirs = other
        .signer()
        .device_list_for_tests(1, &DeviceSet::default())
        .expect("a list");
    let mut nodes = Nodes::answering(vec![Ok(theirs), Ok(vec![0])]);
    let answers = ready(fetch_every_answer(&mut nodes, &account(), || false)).expect("made");
    assert_eq!(answers.len(), 2);
}
