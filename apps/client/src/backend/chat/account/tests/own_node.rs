// SPDX-License-Identifier: AGPL-3.0-only
//! What the runtime tells the UI of the node that answers at the address of
//! the own node: at the open, at each read, and never for another error.

use pigeon_sdk::error::TransportError;
use pigeon_sdk::node_address::{ConnectFailure, KnownNode, NodeEndpoint};
use pigeon_sdk::port::{NodeProbe, ProbedNode};

use super::*;
use crate::backend::chat::own_node::{NotItself, another_answered, ask_on};
use crate::port::chat::{NodeAnswer, StartFault};
use crate::port::doubles::{PLANTED_NODE_ID, node_address};

/// The name and port of the own node of these tests.
const NAME: &str = "mynode.example.org:2049";

/// The own node of these tests, in the stored form.
fn stored() -> String {
    format!("/dns/mynode.example.org/tcp/2049/p2p/{PLANTED_NODE_ID}")
}

/// The failure of a call whose node could not be used because of `failure`.
fn failed(failure: ConnectFailure) -> HandleError {
    HandleError::Sdk(SdkError::Transport(TransportError::connect(failure)))
}

/// The failure of a call that another node answered.
pub(super) fn another() -> HandleError {
    failed(ConnectFailure::NodeIdChanged)
}

/// The rig whose session is on the node [`stored`].
pub(super) fn rig_on_stored(double: Recording) -> Rig {
    let rig = Rig::new(double);
    if let Some(session) = rig.shared.borrow_mut().session.as_mut() {
        session.node = Some(stored());
    }
    rig
}

impl Rig {
    /// The answers told so far, each of them about the own node.
    pub(super) fn answers(&mut self) -> Vec<NodeAnswer> {
        let mut answers = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            if let ChatEvent::OwnNode {
                node,
                name_and_port,
                answer,
            } = event
            {
                assert_eq!(node, node_address(&stored()));
                assert_eq!(name_and_port, NAME);
                answers.push(answer);
            }
        }
        answers
    }

    /// One open up to the inbox, which may fail.
    async fn try_begin(&self) -> Result<u8, StartFault> {
        begin(&self.shared, &self.double, &self.place()).await
    }
}

#[test]
fn an_open_that_another_node_answered_is_told_and_the_next_that_works_ends_it() {
    run(async {
        let mut rig = rig_on_stored(Recording::default());
        rig.double.fail_next_publish(another());
        rig.try_begin().await.expect_err("another node answered");
        assert_eq!(rig.answers(), [NodeAnswer::Another]);
        rig.begin().await;
        assert_eq!(rig.answers(), [NodeAnswer::Itself]);
    });
}

#[test]
fn a_read_that_another_node_answered_is_told_each_time_until_the_own_node_answers() {
    run(async {
        let mut rig = rig_on_stored(Recording::answering(vec![
            Err(another()),
            Err(another()),
            Ok(InboxOutcome::Control),
            Ok(InboxOutcome::Control),
        ]));
        assert!(rig.spawn(NO_TICK));
        until("the fifth read", || rig.count(&read()) == 5).await;
        assert_eq!(
            rig.answers(),
            [NodeAnswer::Another, NodeAnswer::Another, NodeAnswer::Itself]
        );
    });
}

#[test]
fn an_empty_window_of_the_own_node_ends_it_too() {
    run(async {
        let mut rig = rig_on_stored(Recording::answering(vec![
            Err(another()),
            Err(HandleError::Sdk(SdkError::NothingReceived)),
        ]));
        assert!(rig.spawn(NO_TICK));
        until("the third read", || rig.count(&read()) == 3).await;
        assert_eq!(rig.answers(), [NodeAnswer::Another, NodeAnswer::Itself]);
    });
}

#[test]
fn no_other_failure_says_that_another_node_answered() {
    let others = || {
        [
            failed(ConnectFailure::DnsLookupFailed),
            failed(ConnectFailure::DestinationRefused),
            failed(ConnectFailure::ConnectionRefused),
            HandleError::Sdk(SdkError::Transport(TransportError::TimedOut)),
            HandleError::Sdk(SdkError::Transport(TransportError::request(
                ConnectFailure::NodeIdChanged,
            ))),
            HandleError::Busy,
        ]
    };
    assert!(another_answered(&another()));
    for error in others() {
        assert!(!another_answered(&error), "{error:?}");
    }
    run(async {
        // One loop each: the pauses of a loop grow with its failures.
        for error in others() {
            let mut rig = rig_on_stored(Recording::answering(vec![Err(error)]));
            assert!(rig.spawn(NO_TICK));
            until("the second read", || rig.count(&read()) == 2).await;
            assert_eq!(rig.answers(), []);
        }
    });
}

#[test]
fn a_node_with_no_id_in_its_address_is_never_told() {
    // No id was saved, so no node can be another one.
    run(async {
        let mut rig = Rig::new(Recording::answering(vec![Err(another())]));
        assert!(rig.spawn(NO_TICK));
        until("the second read", || rig.count(&read()) == 2).await;
        assert_eq!(rig.answers(), []);
    });
}

/// A probe that ends as it says.
struct Probe(fn(&NodeEndpoint) -> Result<ProbedNode, TransportError>);

impl NodeProbe for Probe {
    fn authenticated_node(
        &self,
        endpoint: &NodeEndpoint,
    ) -> impl Future<Output = Result<ProbedNode, TransportError>> {
        std::future::ready((self.0)(endpoint))
    }
}

/// The answer of the node with the id `id` at `endpoint`.
fn answer_of(id: &str, endpoint: &NodeEndpoint) -> ProbedNode {
    let text = format!("/dns/mynode.example.org/tcp/2049/p2p/{id}");
    let known = KnownNode::parse(&text).expect("a stored address");
    ProbedNode::new(*known.peer_id(), endpoint.multiaddr())
}

#[test]
fn what_the_question_to_the_own_node_finds_is_one_fault_of_the_start_each() {
    const AWAY: NotItself = NotItself::Fault(StartFault::Unreachable);
    let table: [(Probe, Result<(), NotItself>); 9] = [
        (Probe(|at| Ok(answer_of(PLANTED_NODE_ID, at))), Ok(())),
        (
            Probe(|at| {
                let other = "12D3KooWDpJ7As7BWAwRMfu1VU2WCvtNk4UufnuMtMkNfbPcwVXr";
                Ok(answer_of(other, at))
            }),
            Err(NotItself::Another),
        ),
        (
            Probe(|_| Err(TransportError::connect(ConnectFailure::NodeIdChanged))),
            Err(NotItself::Another),
        ),
        (
            Probe(|_| Err(TransportError::connect(ConnectFailure::DnsLookupFailed))),
            Err(AWAY),
        ),
        (
            Probe(|_| Err(TransportError::connect(ConnectFailure::DestinationRefused))),
            Err(AWAY),
        ),
        (
            Probe(|_| Err(TransportError::connect(ConnectFailure::ConnectionRefused))),
            Err(AWAY),
        ),
        (Probe(|_| Err(TransportError::TimedOut)), Err(AWAY)),
        (
            Probe(|_| Err(TransportError::UnexpectedResponse)),
            Err(NotItself::Fault(StartFault::Refused)),
        ),
        (
            Probe(|_| Err(TransportError::InvalidAddress)),
            Err(NotItself::Fault(StartFault::Unclassified)),
        ),
    ];
    run(async {
        for (row, (probe, found)) in table.iter().enumerate() {
            assert_eq!(ask_on(probe, &stored()).await, *found, "row {row}");
        }
    });
    assert_eq!(NotItself::Another.fault(), StartFault::Unreachable);
}
