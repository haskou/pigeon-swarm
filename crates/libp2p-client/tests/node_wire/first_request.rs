// SPDX-License-Identifier: AGPL-3.0-only
//! The first request on a fresh connection to a node leaves with the handshake, not after
//! the local work of the command (ADR 0021 section 2.14: a node closes a connection that
//! opens no stream within its handshake window, 5 s by default).
//!
//! `create-identity` signs the first records and draws a batch of one-time prekeys before
//! it sends anything. When the connection was dialled before that work, the work ran on an
//! idle connection: on a loaded machine it outlasted the window, the node closed the
//! connection, and the first request either found it closed or raced its close ("Connection
//! was closed before a response was received"). The test publishes a new identity through
//! the real libp2p connector with the full default batch, stamps the dials and the first
//! request, and asserts the gap between the dial of the connection that sends and its first
//! request. The first of the two dials is the probe that proves the node before anything is
//! signed (the test `nothing_is_drawn_signed_or_kept_while_a_connection_is_open` of
//! `pigeon-sdk` (`identity::tests::publish_order`) holds that order, and
//! `crates/libp2p-client/tests/it/publish_order.rs` the slow-build case): it is closed unused,
//! and the records are built while no connection is open.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use pigeon_platform::{
    clock::SystemClock,
    monotonic::{MonotonicClock as _, SuspendCountingClock},
};
use pigeon_proto::directory::RecordKind;
use pigeon_sdk::PublishRequest;

use crate::support::{
    self,
    displayed_seed::confirm_new_identity,
    faulty::{Connection, FaultPlan, Faulty, Op, Rule},
    node_process::NodeProcess,
};

/// The network the node serves, as the bytes of its name.
const NETWORK: &[u8] = b"public";

/// One-time prekeys of one batch: the default of `create-identity`.
const FULL_BATCH: usize = 100;

/// The most that may pass between the dial of the sending connection and its first request. The
/// gate of the node waits 5 s; the dial of a loopback node and the sending of a request take
/// milliseconds, so a second is far above what the code needs and far below the gate.
const DIAL_TO_FIRST_REQUEST: Duration = Duration::from_secs(1);

/// The readings of the monotonic clock that a hook stamped, oldest first.
type Stamps = Arc<Mutex<Vec<Duration>>>;

/// A hook that stamps the instant it runs at.
fn stamp(into: &Stamps) -> Arc<dyn Fn() + Send + Sync> {
    let into = Arc::clone(into);
    let clock = SuspendCountingClock::process();
    Arc::new(move || into.lock().unwrap().push(clock.now()))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_request_of_a_published_identity_leaves_right_after_the_dial() {
    let (node, address) = NodeProcess::identities();
    let (confirmed, _seed) = confirm_new_identity();
    let directory = tempfile::tempdir().unwrap();
    let mut identity = confirmed
        .open_profile_in(
            &directory.path().join("profile"),
            b"first-request-password",
            &support::test_cost_environment(),
        )
        .unwrap();
    let dials = Stamps::default();
    let firsts = Stamps::default();
    let plan = FaultPlan::new([
        Rule::on(Op::Connect(Connection::Directory)).runs(stamp(&dials)),
        Rule::on(Op::PublishRecord(RecordKind::IdentityDoc)).runs(stamp(&firsts)),
    ]);

    identity
        .publish(
            &Faulty::new(crate::support::connector(), plan),
            &PublishRequest {
                node_address: address,
                networks: vec![NETWORK.to_vec()],
                one_time_prekeys: FULL_BATCH,
            },
            &SystemClock,
        )
        .await
        .unwrap();

    let (dials, firsts) = (dials.lock().unwrap(), firsts.lock().unwrap());
    assert_eq!(
        dials.len(),
        2,
        "the probe and the connection that sends are dialled"
    );
    assert_eq!(firsts.len(), 1, "one first request is sent");
    let gap = firsts[0].saturating_sub(dials[1]);
    assert!(
        gap < DIAL_TO_FIRST_REQUEST,
        "the first request left {gap:?} after the dial; the node closes a connection that sends none within its handshake window"
    );
    drop(node);
}
