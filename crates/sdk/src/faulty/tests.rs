// SPDX-License-Identifier: AGPL-3.0-only
//! The fault plan fires on the nth call of one operation and nowhere else.

use std::{
    future::Future,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};

use crate::faulty::{FaultPlan, Faulty, Op, Rule};
use crate::{
    error::TransportError,
    port::{DirectoryConnector, DirectoryNode, ViaClient},
    scripted::ScriptedNode,
    test_support::mesh::Mesh,
};

const ACCOUNT: [u8; 32] = [1; 32];
const OTHER_ACCOUNT: [u8; 32] = [2; 32];
const LIST: Op = Op::FetchRecord(RecordKind::DeviceList);
const PUBLISH: Op = Op::PublishRecord(RecordKind::DeviceList);

fn fetch_list(account_id: [u8; 32]) -> DirectoryRequest {
    DirectoryRequest::FetchRecord {
        kind: RecordKind::DeviceList,
        account_id,
    }
}

fn publish_list(record: u8) -> DirectoryRequest {
    DirectoryRequest::PublishRecord {
        kind: RecordKind::DeviceList,
        record: vec![record],
    }
}

fn record(byte: u8) -> DirectoryResponse {
    DirectoryResponse::FetchRecord { record: vec![byte] }
}

/// A node that answers `answers` in order and logs what reached it.
fn faulty(rules: impl IntoIterator<Item = Rule>, answers: usize) -> Faulty<ScriptedNode> {
    let answers = (0..answers)
        .map(|index| record(u8::try_from(index).unwrap()))
        .collect();
    Faulty::new(ScriptedNode::answering(answers), FaultPlan::new(rules))
}

async fn send(
    node: &mut Faulty<ScriptedNode>,
    request: DirectoryRequest,
) -> Result<DirectoryResponse, TransportError> {
    node.request(request, &ViaClient::for_test()).await
}

fn reached(node: &Faulty<ScriptedNode>) -> usize {
    node.inner().requests.len()
}

#[tokio::test]
async fn the_nth_call_of_the_operation_fails_and_the_calls_around_it_go_through() {
    let rule = Rule::on(LIST).call(2).fails(TransportError::InvalidAddress);
    let mut node = faulty([rule], 3);

    let first = send(&mut node, fetch_list(ACCOUNT)).await;
    let second = send(&mut node, fetch_list(ACCOUNT)).await;
    let third = send(&mut node, fetch_list(ACCOUNT)).await;

    assert_eq!(first, Ok(record(0)), "call 1 is not the nth");
    assert_eq!(second, Err(TransportError::InvalidAddress), "call 2 fails");
    assert_eq!(third, Ok(record(1)), "call 3 is not the nth");
    assert_eq!(reached(&node), 2, "the failed call never reached the node");
}

#[tokio::test]
async fn from_keeps_failing_every_call_after_the_nth() {
    let rule = Rule::on(LIST).from(2).fails(TransportError::InvalidAddress);
    let mut node = faulty([rule], 1);

    let first = send(&mut node, fetch_list(ACCOUNT)).await;
    let later = [
        send(&mut node, fetch_list(ACCOUNT)).await,
        send(&mut node, fetch_list(ACCOUNT)).await,
        send(&mut node, fetch_list(ACCOUNT)).await,
    ];

    assert_eq!(first, Ok(record(0)), "call 1 is before the nth");
    assert_eq!(
        later,
        [
            Err(TransportError::InvalidAddress),
            Err(TransportError::InvalidAddress),
            Err(TransportError::InvalidAddress),
        ]
    );
}

#[tokio::test]
async fn every_fails_each_call_and_a_plan_with_no_rule_fails_none() {
    let rule = Rule::on(LIST).every().fails(TransportError::InvalidAddress);
    let mut failing = faulty([rule], 0);
    let mut clean = faulty([], 2);

    assert_eq!(
        send(&mut failing, fetch_list(ACCOUNT)).await,
        Err(TransportError::InvalidAddress)
    );
    assert_eq!(
        send(&mut failing, fetch_list(ACCOUNT)).await,
        Err(TransportError::InvalidAddress)
    );
    assert_eq!(send(&mut clean, fetch_list(ACCOUNT)).await, Ok(record(0)));
    assert_eq!(send(&mut clean, fetch_list(ACCOUNT)).await, Ok(record(1)));
}

#[tokio::test]
async fn a_rule_of_another_operation_neither_fires_nor_counts() {
    let rule = Rule::on(PUBLISH)
        .call(1)
        .fails(TransportError::InvalidAddress);
    let mut node = faulty([rule], 3);

    let fetches = [
        send(&mut node, fetch_list(ACCOUNT)).await,
        send(&mut node, fetch_list(ACCOUNT)).await,
    ];
    let publish = send(&mut node, publish_list(7)).await;

    assert_eq!(fetches, [Ok(record(0)), Ok(record(1))]);
    assert_eq!(
        publish,
        Err(TransportError::InvalidAddress),
        "the first publish is call 1 of its own operation, after two fetches"
    );
    assert_eq!(node.plan().calls(LIST), 2);
    assert_eq!(node.plan().calls(PUBLISH), 1);
}

#[tokio::test]
async fn fail_answer_lose_and_precede_reach_the_node_0_0_1_and_2_times() {
    let fails = Rule::on(PUBLISH)
        .call(1)
        .fails(TransportError::InvalidAddress);
    let answers = Rule::on(PUBLISH).call(1).answers(record(9));
    let loses = Rule::on(PUBLISH).call(1).lose();
    let precedes = Rule::on(PUBLISH).call(1).precedes(publish_list(1));
    let mut counts = Vec::new();
    for rule in [fails, answers, loses, precedes] {
        let mut node = faulty([rule], 2);
        let _ = send(&mut node, publish_list(2)).await;
        counts.push(reached(&node));
    }

    assert_eq!(counts, [0, 0, 1, 2], "fail, answer, lose, precede");
}

#[tokio::test]
async fn answer_returns_the_planted_response_and_the_next_call_is_forwarded() {
    let mut node = faulty([Rule::on(LIST).call(1).answers(record(9))], 1);

    let planted = send(&mut node, fetch_list(ACCOUNT)).await;
    let forwarded = send(&mut node, fetch_list(ACCOUNT)).await;

    assert_eq!(planted, Ok(record(9)));
    assert_eq!(forwarded, Ok(record(0)));
}

#[tokio::test]
async fn lose_ends_in_timed_out_whatever_the_node_answers_and_the_node_still_handles_the_call() {
    // A node that refuses (no scripted answer) and a node that answers.
    for answers in [0, 1] {
        let mut losing = faulty([Rule::on(LIST).call(1).lose()], answers);

        let lost = send(&mut losing, fetch_list(ACCOUNT)).await;

        assert_eq!(
            lost,
            Err(TransportError::TimedOut),
            "the answer is dropped ({answers} scripted)"
        );
        assert_eq!(reached(&losing), 1, "the node still handled the call");
    }
    let mut forwarding = faulty([], 0);
    assert_eq!(
        send(&mut forwarding, fetch_list(ACCOUNT)).await,
        Err(TransportError::UnexpectedResponse),
        "without the rule the node's own refusal is the result"
    );
}

#[tokio::test]
async fn precede_sends_its_request_to_the_node_before_the_call() {
    let rule = Rule::on(PUBLISH).call(1).precedes(publish_list(1));
    let mut node = faulty([rule], 2);

    let response = send(&mut node, publish_list(2)).await;

    assert_eq!(
        response,
        Ok(record(1)),
        "the call itself is answered second"
    );
    assert_eq!(
        node.inner().requests,
        [publish_list(1), publish_list(2)],
        "the preceding request reached the node first"
    );
    assert_eq!(
        node.plan().requests(),
        [publish_list(2)],
        "the plan logs the call of the device, not the preceding request"
    );
}

#[tokio::test]
#[should_panic(expected = "the node refused the request that precedes the call")]
async fn a_preceding_request_the_node_refuses_fails_the_test() {
    let mut node = Faulty::new(
        ScriptedNode::answering(vec![DirectoryResponse::error(ErrorCode::Stale)]),
        FaultPlan::new([Rule::on(PUBLISH).call(1).precedes(publish_list(1))]),
    );

    let _ = send(&mut node, publish_list(2)).await;
}

#[tokio::test]
async fn substitute_sends_the_other_request_and_loses_the_answer() {
    let rule = Rule::on(PUBLISH).call(1).substitutes(publish_list(5));
    let mut node = faulty([rule], 1);

    let result = send(&mut node, publish_list(2)).await;

    assert_eq!(result, Err(TransportError::TimedOut));
    assert_eq!(node.inner().requests, [publish_list(5)]);
}

#[tokio::test]
async fn a_deciding_rule_still_decides_after_a_precede_on_the_same_call() {
    let precedes = Rule::on(PUBLISH).call(1).precedes(publish_list(1));
    let answers = Rule::on(PUBLISH)
        .call(1)
        .answers(DirectoryResponse::error(ErrorCode::Conflict));
    let mut node = faulty([precedes, answers], 1);

    let response = send(&mut node, publish_list(2)).await;

    assert_eq!(response, Ok(DirectoryResponse::error(ErrorCode::Conflict)));
    assert_eq!(
        node.inner().requests,
        [publish_list(1)],
        "the call is not forwarded"
    );
}

#[tokio::test]
async fn the_hook_runs_on_the_nth_call_only_and_the_call_goes_on() {
    let runs = Arc::new(AtomicUsize::new(0));
    let hook = {
        let runs = Arc::clone(&runs);
        Arc::new(move || {
            runs.fetch_add(1, Ordering::SeqCst);
        })
    };
    let mut node = faulty([Rule::on(LIST).call(2).runs(hook)], 3);

    let first = send(&mut node, fetch_list(ACCOUNT)).await;
    assert_eq!(runs.load(Ordering::SeqCst), 0, "call 1 runs no hook");
    let second = send(&mut node, fetch_list(ACCOUNT)).await;
    assert_eq!(runs.load(Ordering::SeqCst), 1, "call 2 runs the hook");
    let third = send(&mut node, fetch_list(ACCOUNT)).await;

    assert_eq!(runs.load(Ordering::SeqCst), 1, "call 3 runs no hook");
    assert_eq!(
        [first, second, third],
        [Ok(record(0)), Ok(record(1)), Ok(record(2))]
    );
}

#[test]
fn delay_stays_pending_after_one_poll_and_a_plain_call_is_ready() {
    let mut delayed = faulty([Rule::on(LIST).call(1).delays()], 1);
    let mut plain = faulty([], 1);
    let mut context = Context::from_waker(Waker::noop());
    let via = ViaClient::for_test();

    let delayed_poll = pin!(delayed.request(fetch_list(ACCOUNT), &via)).poll(&mut context);
    let plain_poll = pin!(plain.request(fetch_list(ACCOUNT), &via)).poll(&mut context);

    assert!(
        matches!(delayed_poll, Poll::Pending),
        "the call never answers"
    );
    assert!(
        matches!(plain_poll, Poll::Ready(Ok(_))),
        "no rule, no delay"
    );
    assert_eq!(reached(&delayed), 0, "the node never saw the delayed call");
}

#[tokio::test]
async fn after_arms_the_rule_only_once_the_other_operation_was_seen() {
    let rule = Rule::on(LIST)
        .every()
        .after(PUBLISH)
        .fails(TransportError::InvalidAddress);
    let mut node = faulty([rule], 4);

    let before = send(&mut node, fetch_list(ACCOUNT)).await;
    let publish = send(&mut node, publish_list(1)).await;
    let after = send(&mut node, fetch_list(ACCOUNT)).await;

    assert_eq!(before, Ok(record(0)), "no publish seen yet");
    assert_eq!(
        publish,
        Ok(record(1)),
        "the armed operation itself is not hit"
    );
    assert_eq!(after, Err(TransportError::InvalidAddress), "armed now");
}

#[tokio::test]
async fn an_account_rule_fires_for_the_account_it_names_and_for_no_other() {
    let rule = Rule::on(LIST).of(ACCOUNT).answers(record(9));
    let mut node = faulty([rule], 1);

    let other = send(&mut node, fetch_list(OTHER_ACCOUNT)).await;
    let named = send(&mut node, fetch_list(ACCOUNT)).await;

    assert_eq!(other, Ok(record(0)), "another account goes to the node");
    assert_eq!(named, Ok(record(9)), "the named account is answered");
}

#[tokio::test]
async fn begin_replaces_the_rules_and_zeroes_the_counters_and_the_log() {
    let rule = Rule::on(LIST).call(1).fails(TransportError::InvalidAddress);
    let mut node = faulty([rule.clone()], 3);
    assert_eq!(
        send(&mut node, fetch_list(ACCOUNT)).await,
        Err(TransportError::InvalidAddress)
    );
    assert_eq!(send(&mut node, fetch_list(ACCOUNT)).await, Ok(record(0)));
    assert_eq!(node.plan().calls(LIST), 2);

    node.plan().begin([rule]);

    assert_eq!(node.plan().calls(LIST), 0, "the counter is zero");
    assert!(node.plan().requests().is_empty(), "the log is empty");
    assert_eq!(
        send(&mut node, fetch_list(ACCOUNT)).await,
        Err(TransportError::InvalidAddress),
        "the next call is call 1 again"
    );
    node.plan().begin([]);
    assert_eq!(send(&mut node, fetch_list(ACCOUNT)).await, Ok(record(1)));
}

#[tokio::test]
async fn the_plan_logs_every_request_in_order_whatever_the_rules_did() {
    let rule = Rule::on(PUBLISH).call(1).lose();
    let mut node = faulty([rule], 2);

    let _ = send(&mut node, publish_list(1)).await;
    let _ = send(&mut node, fetch_list(ACCOUNT)).await;

    assert_eq!(
        node.plan().requests(),
        [publish_list(1), fetch_list(ACCOUNT)]
    );
}

#[tokio::test]
async fn a_wrapped_connector_shares_one_plan_across_its_connections() {
    let mesh: Mesh = Mesh::default();
    mesh.serve_record(ACCOUNT, RecordKind::DeviceList, vec![4]);
    let rule = Rule::on(LIST).call(2).fails(TransportError::InvalidAddress);
    let connector = Faulty::new(mesh, FaultPlan::new([rule]));
    let via = ViaClient::for_test();

    let mut first = connector
        .connect_directory(crate::port::NetworkEntry::public(), "a")
        .await
        .unwrap();
    let mut second = connector
        .connect_directory(crate::port::NetworkEntry::public(), "b")
        .await
        .unwrap();
    let on_first = first.request(fetch_list(ACCOUNT), &via).await;
    let on_second = second.request(fetch_list(ACCOUNT), &via).await;
    let again_on_first = first.request(fetch_list(ACCOUNT), &via).await;

    assert_eq!(on_first, Ok(record(4)), "call 1 of the plan");
    assert_eq!(
        on_second,
        Err(TransportError::InvalidAddress),
        "call 2 of the plan, on the other connection"
    );
    assert_eq!(again_on_first, Ok(record(4)), "call 3 of the plan");
    assert_eq!(
        first.node_peer_id(),
        b"mesh node",
        "the peer id is the node's"
    );
}
