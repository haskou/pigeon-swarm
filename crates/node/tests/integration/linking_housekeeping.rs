// SPDX-License-Identifier: AGPL-3.0-only
//! The end of a temporary linking queue, tests first (card PS-617, ADR 0025
//! §2.6.3 and §2.6.6, ADR 0021 §2.7; SL-T610 cases B3, A22 and A35).
//!
//! - **B3, sweep half**: at the end of the grace the periodic sweep of the node
//!   (`IntroService::expire`, what `run_expiry_sweep` calls) deletes the queue,
//!   its blobs and every writer's share with no request at all. The lazy half
//!   (a request finds the grace over) is in `linking_lifecycle`.
//! - **A22**: two concurrent valid closes, a close racing the grace sweep and a
//!   close after a restart delete once and release once, so a prefix is still
//!   capped at two live bundles afterwards (planted bug D11, a double release).
//! - **A35**: after a restart no bundle, binding, linking row, count or bucket
//!   survives, and `FetchLinkingBundle` and `ReadIntro` are `DENIED` (planted bug
//!   D16, a restart that keeps the rows).
//!
//! The clock is the test's `ManualClock`; every bundle is signed by a real
//! `TemporaryIdentity`, every close proof by its own `sign_linking_close`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::{
    sync::{Arc, Barrier},
    thread,
    time::{Duration, Instant},
};

use common::{
    WAIT,
    intro_node::{INTRO_BLOB_BYTES, IntroNode, denied},
    linking::{
        Invitation, LIFETIME_MS, ROOMY_RATE, advance_ms, assert_tokens_left, close, close_as,
        close_challenge, deliver_from, fetch, free_slots, publish_as, published_from, read,
        reserve, stored_intro_rows,
    },
};
use libp2p::PeerId;
use pigeon_node::{
    connection_gate::SourcePrefix,
    intro::{QueueKind, sweep::run_expiry_sweep},
};
use pigeon_proto::mailbox_v1::{Response, limits::ACCOUNT_ID_BYTES};

/// The source prefix that publishes the bundles.
const PUBLISHER: u32 = 70;
/// Two source prefixes that write into the temporary queues.
const WRITER_ONE: u32 = 71;
const WRITER_TWO: u32 = 72;

/// The size of the blobs these tests write.
const BLOB: u64 = INTRO_BLOB_BYTES as u64;

fn writer_prefix(writer: u32) -> SourcePrefix {
    SourcePrefix::V4(writer)
}

fn blob() -> Vec<u8> {
    vec![0x5A; INTRO_BLOB_BYTES]
}

fn write(node: &IntroNode, account: &[u8; ACCOUNT_ID_BYTES], writer: u32) {
    assert_eq!(
        deliver_from(node, account, writer, blob()),
        Response::PutIntro,
        "a write from prefix {writer}"
    );
}

/// Every share and total the queue held is back: nothing in the ledger, nothing
/// in the file.
fn assert_nothing_held(node: &IntroNode) {
    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), 0, "reserve");
    assert_eq!(node.intro.prefix_bytes(writer_prefix(WRITER_ONE)), 0);
    assert_eq!(node.intro.prefix_bytes(writer_prefix(WRITER_TWO)), 0);
    assert_eq!(stored_intro_rows(node), 0, "rows of intro.db");
}

#[test]
fn the_sweep_deletes_the_queue_its_blobs_and_every_share_at_the_end_of_the_grace_with_no_request() {
    // B3, sweep half (§2.6.3): one millisecond before the end nothing goes; at
    // the end one sweep deletes the blobs of two writers and gives both shares
    // back. Only the node's own state is read here (the ledger and the file),
    // so no request can have expired the queue lazily.
    let node = IntroNode::new(&ROOMY_RATE);
    let invitation = published_from(&node, PUBLISHER);
    let account = invitation.temporary_id();
    write(&node, &account, WRITER_ONE);
    write(&node, &account, WRITER_TWO);
    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), 2 * BLOB);

    advance_ms(&node, LIFETIME_MS - 1);
    node.intro.expire().unwrap();
    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), 2 * BLOB);
    assert_eq!(stored_intro_rows(&node), 2);

    advance_ms(&node, 1);
    node.intro.expire().unwrap();
    assert_nothing_held(&node);
}

#[test]
fn the_sweep_leaves_a_live_invitation_and_a_stranger_queue_alone() {
    // The grace end of one invitation is not the end of another one, and the
    // sweep touches no queue of a device.
    let node = IntroNode::new(&ROOMY_RATE);
    let old = published_from(&node, PUBLISHER);
    write(&node, &old.temporary_id(), WRITER_ONE);
    advance_ms(&node, 100_000);
    let young = published_from(&node, PUBLISHER);
    write(&node, &young.temporary_id(), WRITER_ONE);

    advance_ms(&node, LIFETIME_MS - 100_000);
    node.intro.expire().unwrap();

    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), BLOB);
    assert_eq!(node.intro.prefix_bytes(writer_prefix(WRITER_ONE)), BLOB);
    assert_eq!(stored_intro_rows(&node), 1);
    assert_eq!(common::linking::blobs_of(&read(&node, &young)), 1);
    assert_eq!(read(&node, &old), denied());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_periodic_task_of_the_node_deletes_the_queue_at_the_end_of_the_grace() {
    // The task `main` spawns (`run_expiry_sweep` over the intro service the
    // production wiring built) reaches the end of a linking queue by itself.
    let node = IntroNode::new(&ROOMY_RATE);
    let invitation = published_from(&node, PUBLISHER);
    write(&node, &invitation.temporary_id(), WRITER_ONE);
    advance_ms(&node, LIFETIME_MS);

    let sweeping = tokio::spawn(run_expiry_sweep(
        Arc::clone(&node.intro),
        Duration::from_millis(10),
    ));
    let deadline = Instant::now() + WAIT;
    while node.intro.slice_bytes(QueueKind::Linking) != 0 {
        assert!(
            Instant::now() < deadline,
            "the sweep never deleted the queue"
        );
        tokio::task::yield_now().await;
    }
    sweeping.abort();
    assert_nothing_held(&node);
}

/// A close request that is ready to send: the nonce was issued to `requester`
/// and the proof is the temporary device key's, bound to this node.
struct ReadyClose {
    requester: PeerId,
    proof: [u8; 64],
    nonce: pigeon_proto::challenge::ChallengeNonce,
}

fn ready_close(node: &IntroNode, invitation: &Invitation) -> ReadyClose {
    let requester = PeerId::random();
    let nonce = close_challenge(node, &requester, &invitation.temporary_id());
    let proof = invitation
        .temporary
        .sign_linking_close(&node.peer.to_bytes(), &nonce)
        .unwrap();
    ReadyClose {
        requester,
        proof: *proof.as_bytes(),
        nonce,
    }
}

fn send(node: &IntroNode, invitation: &Invitation, ready: &ReadyClose) -> Response {
    close_as(
        node,
        &ready.requester,
        &invitation.temporary_id(),
        ready.proof,
        ready.nonce,
    )
}

#[test]
fn two_concurrent_valid_closes_delete_once_and_release_once() {
    // A22: both closes carry their own valid nonce and proof, and both reach
    // the delete together. One answers `CloseLinking`, the other `DENIED`; the
    // other invitation of the same prefix and the same writer keeps its slot,
    // its blob and its share.
    let node = IntroNode::new(&ROOMY_RATE);
    let closed = published_from(&node, PUBLISHER);
    let kept = published_from(&node, PUBLISHER);
    write(&node, &closed.temporary_id(), WRITER_ONE);
    write(&node, &kept.temporary_id(), WRITER_ONE);
    let ready = [ready_close(&node, &closed), ready_close(&node, &closed)];

    let barrier = Barrier::new(2);
    let answers: Vec<Response> = thread::scope(|scope| {
        let handles: Vec<_> = ready
            .iter()
            .map(|ready| {
                scope.spawn(|| {
                    barrier.wait();
                    send(&node, &closed, ready)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    assert_eq!(
        answers
            .iter()
            .filter(|answer| **answer == Response::CloseLinking)
            .count(),
        1,
        "exactly one close deletes: {answers:?}"
    );
    assert_eq!(
        answers.iter().filter(|answer| **answer == denied()).count(),
        1
    );
    assert_exactly_the_kept_invitation_is_left(&node, &kept);
}

/// One invitation of `PUBLISHER` with one blob of `WRITER_ONE` is all that is
/// left: its slice, its share, its row and its place in the prefix cap.
fn assert_exactly_the_kept_invitation_is_left(node: &IntroNode, kept: &Invitation) {
    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), BLOB, "reserve");
    assert_eq!(
        node.intro.prefix_bytes(writer_prefix(WRITER_ONE)),
        BLOB,
        "share of the writer"
    );
    assert_eq!(stored_intro_rows(node), 1, "rows");
    assert_eq!(common::linking::blobs_of(&read(node, kept)), 1);
    assert_eq!(
        free_slots(node, PUBLISHER, 5),
        1,
        "the prefix holds the kept bundle, so one place is free and not two"
    );
}

#[test]
fn a_close_racing_the_grace_sweep_deletes_once_and_releases_once() {
    // A22: the close and the sweep meet at the very end of the grace. Whichever
    // reaches the invitation first deletes it; the close is `DENIED` (the grace
    // is over by the node's clock) and nothing is released twice.
    let node = IntroNode::new(&ROOMY_RATE);
    let ending = published_from(&node, PUBLISHER);
    write(&node, &ending.temporary_id(), WRITER_ONE);
    advance_ms(&node, 100_000);
    let kept = published_from(&node, PUBLISHER);
    write(&node, &kept.temporary_id(), WRITER_ONE);
    advance_ms(&node, 70_000);
    let ready = ready_close(&node, &ending);
    advance_ms(&node, LIFETIME_MS - 170_000);

    let barrier = Barrier::new(2);
    let answer = thread::scope(|scope| {
        let sweeping = scope.spawn(|| {
            barrier.wait();
            node.intro.expire().unwrap()
        });
        let closing = scope.spawn(|| {
            barrier.wait();
            send(&node, &ending, &ready)
        });
        sweeping.join().unwrap();
        closing.join().unwrap()
    });

    assert_eq!(answer, denied());
    assert_exactly_the_kept_invitation_is_left(&node, &kept);
}

#[test]
fn a_close_and_then_the_sweep_of_the_same_invitation_release_once() {
    // A22: the invitation was closed; its grace end passes later and the sweep
    // finds nothing of it to release again.
    let node = IntroNode::new(&ROOMY_RATE);
    let closed = published_from(&node, PUBLISHER);
    write(&node, &closed.temporary_id(), WRITER_ONE);
    advance_ms(&node, 100_000);
    let kept = published_from(&node, PUBLISHER);
    write(&node, &kept.temporary_id(), WRITER_ONE);
    assert_eq!(close(&node, &closed), Response::CloseLinking);

    advance_ms(&node, LIFETIME_MS - 100_000);
    node.intro.expire().unwrap();

    assert_exactly_the_kept_invitation_is_left(&node, &kept);
}

#[test]
fn a_close_after_a_restart_is_denied_and_releases_nothing() {
    // A22, third half: the restart already deleted the invitation. The proof is
    // valid for the restarted node (it is bound to its identity), so only the
    // absence of the bundle refuses it.
    let first = IntroNode::new(&ROOMY_RATE);
    let invitation = published_from(&first, PUBLISHER);
    write(&first, &invitation.temporary_id(), WRITER_ONE);
    let second = IntroNode::in_dir(first.into_data_dir(), &ROOMY_RATE);

    assert_eq!(close(&second, &invitation), denied());
    assert_nothing_held(&second);
    assert_eq!(free_slots(&second, PUBLISHER, 5), 2, "the cap is two");
}

#[test]
fn a_restart_leaves_no_bundle_binding_row_count_or_bucket() {
    // A35 (§2.6.3, §2.6.6, §2.6.7): bundles, bindings, counts and buckets live
    // in memory, and the rows of the temporary queue are deleted at the start.
    let first = IntroNode::new(&[]);
    let one = published_from(&first, PUBLISHER);
    let two = published_from(&first, PUBLISHER);
    write(&first, &one.temporary_id(), WRITER_ONE);
    write(&first, &two.temporary_id(), WRITER_TWO);
    assert_eq!(stored_intro_rows(&first), 2);

    let second = IntroNode::in_dir(first.into_data_dir(), &[]);

    // No bundle, no binding.
    for invitation in [&one, &two] {
        let account = invitation.temporary_id();
        assert_eq!(fetch(&second, &account), denied(), "fetch");
        assert_eq!(read(&second, invitation), denied(), "read");
        assert_eq!(reserve(&second, &account), denied(), "reserve");
        assert_eq!(close(&second, invitation), denied(), "close");
    }
    // No row, no share, no reserve held.
    assert_nothing_held(&second);
    // No bucket: the publisher has all five tokens of a fresh burst, which it
    // could not if the three spent ones had survived.
    assert_eq!(
        publish_as(&second, PUBLISHER, one.bytes()),
        Response::PublishLinkingBundle,
        "the same bundle is a new publish, not a retry of a surviving entry"
    );
    assert_tokens_left(&second, PUBLISHER, 4);
}

#[test]
fn a_restart_gives_the_prefix_its_two_places_back() {
    // A35, count half: the per-prefix count started at zero.
    let first = IntroNode::new(&ROOMY_RATE);
    published_from(&first, PUBLISHER);
    published_from(&first, PUBLISHER);
    assert_eq!(free_slots(&first, PUBLISHER, 5), 0);
    let second = IntroNode::in_dir(first.into_data_dir(), &ROOMY_RATE);
    assert_eq!(free_slots(&second, PUBLISHER, 5), 2);
}

#[test]
fn the_sweep_deletes_the_expired_entry_and_its_count_of_a_service_with_no_request() {
    // The registry half of B3, which a request cannot show (a request deletes
    // lazily): a service built over the node's intro queues registers itself
    // with the periodic expiry, and the sweep alone empties it at the grace end.
    let node = IntroNode::new(&ROOMY_RATE);
    let service = common::linking::linking_service(
        &node,
        Arc::new(common::linking::NoStoredAccounts),
        pigeon_node::linking::LinkingLimits {
            publish_rate: pigeon_node::linking::PublishRate::new(60, 20).unwrap(),
            linking_reserve_bytes: 4 * 1024 * 1024,
            max_tracked_prefixes: 512,
        },
    );
    for _ in 0..2 {
        let invitation = Invitation::now(&node);
        let bundle = pigeon_proto::mailbox_v1::LinkingBundleBytes::new(*invitation.bytes());
        assert_eq!(
            service.publish(&bundle, Some(SourcePrefix::V4(PUBLISHER))),
            pigeon_node::linking::PublishOutcome::Applied
        );
    }
    assert_eq!(service.live_invitations(), 2);

    advance_ms(&node, LIFETIME_MS - 1);
    node.intro.expire().unwrap();
    assert_eq!(service.live_invitations(), 2, "one millisecond early");

    advance_ms(&node, 1);
    node.intro.expire().unwrap();
    assert_eq!(service.live_invitations(), 0);
}

#[test]
fn a_dropped_linking_service_leaves_the_periodic_sweep() {
    // The intro service holds the registration weakly: it never keeps a
    // dropped service alive and the sweep survives its absence.
    let node = IntroNode::new(&ROOMY_RATE);
    let service = common::linking::linking_service(
        &node,
        Arc::new(common::linking::NoStoredAccounts),
        pigeon_node::linking::LinkingLimits {
            publish_rate: pigeon_node::linking::PublishRate::default(),
            linking_reserve_bytes: 4 * 1024 * 1024,
            max_tracked_prefixes: 8,
        },
    );
    drop(service);
    assert_eq!(node.intro.expire().unwrap(), 0);
}
