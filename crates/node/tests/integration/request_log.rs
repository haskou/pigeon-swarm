// SPDX-License-Identifier: AGPL-3.0-only
//! What a node writes to its log for the requests it does not serve (spec 4.5,
//! "Streams per connection"): a flood of requests over the rate of one
//! connection writes no line at `info` or above while it runs, and one summary
//! line per protocol with the count when the node stops (the same line it
//! writes every 60 s).
//!
//! The watch is the process-wide log of `common::log_watch` (the node's own
//! subscriber, `info` and above). A line per request at any of those levels,
//! on the path of a served or a dropped request, grows the log during the flood
//! and fails the first test, whatever macro or spelling wrote it.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{sync::Arc, time::Duration};

use libp2p::identity::Keypair;
use pigeon_node::mailbox_v1::replay::MemoryConfirmState;

use crate::common::{
    TestClient, WAIT, is_probe_answer, log_watch, probe_request, served::serve_v1_as,
};

/// Requests of the flood: ten times the burst of the connection.
const BURST: u32 = 3;
const FLOOD: u32 = 30;

/// The line the node writes for what it did not serve.
const SUMMARY: &str = "requests not served in the last interval";

#[tokio::test(flavor = "multi_thread")]
async fn a_flood_over_the_rate_writes_no_line_while_it_runs_and_one_summary_line_when_the_node_stops()
 {
    log_watch::install();
    let (node, _events) = serve_v1_as(
        &["--requests-per-second", "1", "--request-burst", "3"],
        Arc::new(MemoryConfirmState::new()),
        Keypair::generate_ed25519(),
    )
    .await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    // The line of the connection itself is written by the node a moment after
    // the client sees the connection; from here on only requests happen.
    let connected = format!("connected peer_id={}", client.local_peer_id());
    tokio::time::timeout(WAIT, async {
        while !log_watch::output().contains(&connected) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the node did not log the connection");
    let before = log_watch::output().len();
    let mut unanswered = 0_u32;
    for _ in 0..BURST + FLOOD {
        let answer = client.request_v1(peer, probe_request()).await;
        if !answer.is_ok_and(|response| is_probe_answer(&response)) {
            unanswered += 1;
        }
    }
    assert!(unanswered > 0, "the flood was not limited");
    let during = log_watch::output()[before..].to_owned();
    assert_eq!(
        during, "",
        "the node wrote a line while it dropped requests"
    );

    drop(node);
    let summary = tokio::time::timeout(WAIT, async {
        loop {
            let lines: Vec<String> = log_watch::output()[before..]
                .lines()
                .filter(|line| line.contains(SUMMARY))
                .map(str::to_owned)
                .collect();
            if !lines.is_empty() {
                return lines;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the node wrote no summary when it stopped");
    assert_eq!(summary.len(), 1, "{summary:?}");
    assert!(summary[0].contains("mailbox/1"), "{summary:?}");
    assert!(
        summary[0].contains(&format!("dropped_over_rate={unanswered}")),
        "{unanswered} requests were not answered: {summary:?}"
    );
    assert!(summary[0].contains("responses_not_sent=0"), "{summary:?}");
}
