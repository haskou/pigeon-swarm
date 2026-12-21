// SPDX-License-Identifier: AGPL-3.0-only
//! What the notify streams do with time (ADR 0036 rules 4 and 5), in real time
//! because the heartbeat and the answer limits are protocol values of 30 s and
//! 60 s and the tests run the node as it is: the heartbeat, the stream that
//! stops answering, the connection a held stream keeps open, and the time from a
//! `Put` to its notice. The rules of the frame order are unit tests of
//! `pigeon-net` (`NodeFrames`); here they run over a real connection.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::time::{Duration, Instant};

use common::{
    WAIT,
    notify_client::{
        Read, accepted_mailbox_stream, blob, connected, put_request_of, registered, serve_notify,
    },
};
use pigeon_proto::mailbox_v1::{Response, notify::NodeFrame};

/// The heartbeat of the protocol and the wait for one answer.
const HEARTBEAT: Duration = Duration::from_secs(30);
const ANSWER: Duration = Duration::from_secs(60);
/// What a frame may be late by on a busy host.
const SLACK: Duration = Duration::from_secs(4);

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_stream_hears_a_heartbeat_every_30_seconds_and_stays_open_while_it_answers() {
    let served = serve_notify(&[]).await;
    let (mut holder, node) = connected(&served).await;
    let owner = registered(&mut holder, node).await;
    let mut stream = accepted_mailbox_stream(&mut holder, node, &owner).await;
    let accepted = Instant::now();
    for beat in 1..=2_u32 {
        let frame = stream.frame(&mut holder, HEARTBEAT + SLACK).await;
        assert_eq!(frame, Ok(Some(NodeFrame::Heartbeat)), "heartbeat {beat}");
        let at = accepted.elapsed();
        assert!(
            at + Duration::from_secs(1) >= HEARTBEAT * beat && at <= (HEARTBEAT + SLACK) * beat,
            "heartbeat {beat} came after {at:?}"
        );
        assert!(stream.answer(&mut holder).await);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_that_does_not_answer_a_frame_is_closed_after_60_seconds_and_gets_no_other_frame()
{
    let served = serve_notify(&[]).await;
    let (mut holder, node) = connected(&served).await;
    let (mut writer, _) = connected(&served).await;
    let owner = registered(&mut holder, node).await;
    let mut stream = accepted_mailbox_stream(&mut holder, node, &owner).await;
    assert_eq!(
        writer
            .request_v1(node, put_request_of(&served, &owner, &blob(1)))
            .await
            .unwrap(),
        Response::Put
    );
    assert_eq!(
        stream.frame(&mut holder, WAIT).await,
        Ok(Some(NodeFrame::Notice))
    );
    let unanswered = Instant::now();
    // More landings, no answer: the node writes nothing more and then ends it.
    assert_eq!(
        writer
            .request_v1(node, put_request_of(&served, &owner, &blob(2)))
            .await
            .unwrap(),
        Response::Put
    );
    assert_eq!(stream.read(&mut holder, ANSWER + SLACK).await, Read::End);
    let waited = unanswered.elapsed();
    assert!(
        waited + Duration::from_secs(1) >= ANSWER && waited <= ANSWER + SLACK,
        "ended after {waited:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_stream_keeps_its_connection_open_past_the_idle_timeout() {
    let served = serve_notify(&["--idle-timeout-secs", "2"]).await;
    let (mut holder, node) = connected(&served).await;
    let (mut idle, idle_node) = connected(&served).await;
    let owner = registered(&mut holder, node).await;
    let _stream = accepted_mailbox_stream(&mut holder, node, &owner).await;

    // Three times the idle timeout: the connection that holds no stream is
    // closed by the node, the one that holds a stream is not.
    let settle = Duration::from_secs(6);
    assert!(!idle.stays_connected(idle_node, settle).await, "control");
    assert!(holder.stays_connected(node, Duration::ZERO).await);
    // The connection still carries requests.
    holder.challenge_v1(node, owner.id()).await;
}

/// The value at `part` of 100 in `sorted`.
fn percentile(sorted: &[Duration], part: usize) -> Duration {
    sorted[(sorted.len() * part).div_ceil(100).saturating_sub(1)]
}

#[tokio::test(flavor = "multi_thread")]
async fn the_time_from_a_put_to_its_notice_is_measured_over_a_local_node() {
    // The writer sends a Put every 20 ms or so, faster than the default rate of
    // one connection (10 a second, burst 20), which drops the request over it
    // unanswered; this measures the notice, not the rate limit.
    let served = serve_notify(&["--requests-per-second", "1000", "--request-burst", "1000"]).await;
    let (mut holder, node) = connected(&served).await;
    let (mut writer, _) = connected(&served).await;
    let owner = registered(&mut holder, node).await;
    let mut stream = accepted_mailbox_stream(&mut holder, node, &owner).await;
    let mut seen = Vec::new();
    for n in 0..40_u8 {
        let sent = Instant::now();
        let request = put_request_of(&served, &owner, &blob(n));
        let (response, frame) = tokio::join!(writer.request_v1(node, request), async {
            let frame = stream.frame(&mut holder, WAIT).await;
            (frame, sent.elapsed())
        });
        assert_eq!(response.unwrap(), Response::Put);
        assert_eq!(frame.0, Ok(Some(NodeFrame::Notice)));
        seen.push(frame.1);
        assert!(stream.answer(&mut holder).await);
    }
    seen.sort();
    let (p50, p95) = (percentile(&seen, 50), percentile(&seen, 95));
    eprintln!(
        "NOTIFY LATENCY put to notice, {} puts: p50 {p50:?} p95 {p95:?}",
        seen.len()
    );
    assert!(p95 < Duration::from_secs(2), "p95 {p95:?}");
}
