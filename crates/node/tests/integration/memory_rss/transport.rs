// SPDX-License-Identifier: AGPL-3.0-only
//! The transport term of the memory bound (ADR 0021 section 2.14): one
//! connection at the stream limit, every stream's credit spent in one-byte
//! frames.

use super::{STREAM_CREDIT, STREAMS_PER_CONNECTION, peak_resident_bytes, spawn_stressed};
use crate::common::{
    WAIT,
    raw_streams::{RawClient, flood_one_byte_frames, is_refused},
};

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use pigeon_net::transport::transport_stream_limit;
use pigeon_platform::data_dir::private_tempdir;
use tokio::{sync::mpsc, task::JoinSet};

/// What the vendored `yamux` holds at most per stream of receive window, in
/// bytes: three credits and the framing of the chunks the stream's reads leave
/// behind (`vendor/yamux/PIGEON-PATCH.md`, `H <= 3W + 14 880 B`).
const HELD_PER_STREAM_AT_MOST: usize = 3 * STREAM_CREDIT + 14_880;
/// What the one-byte-frames test may add to the transport term: the memory of
/// the connection that is not receive window (the TLS buffers, the tasks).
const TRANSPORT_MARGIN: usize = 16 << 20;
/// A protocol the node does not serve: the one-byte-frames test asks for it on
/// one more stream once the others have spent their credit, and the refusal
/// tells it the node has read the connection up to there.
const UNSERVED_PROTOCOL: &str = "/pigeon/unserved/0";
/// How long the node gives a stream to finish negotiating: the default of
/// `SubstreamProtocol` in `libp2p-swarm` 0.48.0. A stream still filling its
/// credit at this age is closed by the node, so every window of the
/// one-byte-frames test must be full, and the peak read, before it.
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the one-byte-frames test waits for every stream to spend its credit:
/// a guard against a hang, not a pace. The node ends a negotiation after 10 s,
/// which closes a stream that is still filling and fails the test sooner, with
/// the bytes of that stream.
const FILL_WITHIN: Duration = Duration::from_secs(60);

#[ignore = "opens one connection and writes millions of frames; run on demand in release"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rss_of_one_byte_frames_at_the_stream_limit_stays_under_the_transport_term() {
    // The node holds `V` streams per connection: the client's, and the four of
    // `identify` (ADR 0021 section 2.14), so the client opens `V - 4` and the
    // connection is not closed for having more.
    let streams = transport_stream_limit(STREAMS_PER_CONNECTION) - 4;
    let dir = private_tempdir().unwrap();
    // The streams only negotiate, so the connection never gets a class, and the
    // node closes such a connection after 5 s by default (ADR 0034 section 2.4).
    // A client that opens one request stream first keeps its connection; the
    // longer deadline stands for it and leaves every stream to the flood.
    let node = spawn_stressed(dir.path(), &["--proof-deadline-secs", "30"]);
    let address = node.listen_addr("/tcp/");
    let before = peak_resident_bytes(node.pid());

    let client = RawClient::connect_tcp_batched(&address).await;
    let (credit_spent_sender, mut credit_spent) = mpsc::unbounded_channel();
    let written: Vec<Arc<AtomicUsize>> = (0..streams).map(|_| Arc::default()).collect();
    let started = Instant::now();
    let mut flooders = JoinSet::new();
    for count in &written {
        let stream = client.open().await.unwrap();
        flooders.spawn(flood_one_byte_frames(
            stream,
            Arc::clone(count),
            STREAM_CREDIT,
            credit_spent_sender.clone(),
        ));
    }
    drop(credit_spent_sender);
    let shortest_so_far = || {
        written
            .iter()
            .map(|count| count.load(Ordering::Relaxed))
            .min()
            .unwrap_or(0)
    };
    // Every stream spends its credit before the peak is read, and none may be
    // closed first: the windows are full together, not one after the other.
    let deadline = tokio::time::sleep(FILL_WITHIN);
    tokio::pin!(deadline);
    let mut spent_credits = 0;
    while spent_credits < streams {
        tokio::select! {
            Some(()) = credit_spent.recv() => spent_credits += 1,
            Some(ended) = flooders.join_next() => panic!(
                "a stream was closed after it wrote {} B, with {spent_credits} of {streams} credits of {STREAM_CREDIT} B \
                 spent after {:?}: the node ends a negotiation at 10 s, and every window must be full before",
                ended.unwrap(),
                started.elapsed(),
            ),
            () = &mut deadline => panic!(
                "after {FILL_WITHIN:?}, {spent_credits} of {streams} streams spent their credit of {STREAM_CREDIT} B; \
                 the shortest wrote {} B",
                shortest_so_far(),
            ),
        }
    }
    let filled_in = started.elapsed();
    // A credit spent at the client is not yet a byte held by the node: it can
    // still sit in a socket buffer of either side. `yamux` delivers the frames of
    // a connection in order, so once the node refuses a protocol asked for on a
    // stream opened now, it has taken in the frames that were in the socket
    // buffers when the stream was opened. Not all of the later ones:
    // `vendor/yamux` queues up to `mpsc::channel(10)` frames per stream, so up to
    // about 11 one-byte frames of each flood stream may still trail the probe,
    // at most about 352 B in all, against a term of hundreds of MiB. One stream
    // more stays under `V`: of the four of `identify`, this client opens none,
    // so the node holds at most its own two beside the `V - 4` and this one.
    let probe = client.open().await.unwrap();
    assert!(
        tokio::time::timeout(WAIT, is_refused(probe, UNSERVED_PROTOCOL))
            .await
            .expect("the node did not answer a stream opened after the flood")
            .unwrap(),
        "the node must refuse a protocol it does not serve"
    );

    let peak = peak_resident_bytes(node.pid());
    assert!(
        flooders.try_join_next().is_none(),
        "a stream was closed before the peak was read: its window was not held with the others"
    );
    assert!(
        started.elapsed() < NEGOTIATION_TIMEOUT,
        "the peak was read {:?} after the streams opened, past the negotiation timeout of {NEGOTIATION_TIMEOUT:?}: \
         the node may have closed a stream that was still filling",
        started.elapsed()
    );
    let sent: usize = written
        .iter()
        .map(|count| count.load(Ordering::Relaxed))
        .sum();
    let shortest = shortest_so_far();
    let growth = peak.saturating_sub(before);
    let credit = streams * STREAM_CREDIT;
    let term = streams * HELD_PER_STREAM_AT_MOST + TRANSPORT_MARGIN;
    // `f`, the factor of the transport term: bytes held per byte of credit.
    #[allow(clippy::cast_precision_loss, reason = "a printed ratio")]
    let factor = growth as f64 / credit as f64;
    println!(
        "VmHWM of the node: before {before} B, after {peak} B; growth {} MiB for {streams} streams that sent {} MiB \
         (the shortest {shortest} B), every credit spent after {filled_in:?}, against a credit of {} MiB: \
         f = {factor:.2}; the bound of the pattern is {} MiB",
        growth >> 20,
        sent >> 20,
        credit >> 20,
        term >> 20,
    );
    // Each stream, not only the sum: one short stream would hide behind the others.
    assert!(
        shortest >= STREAM_CREDIT,
        "a stream wrote {shortest} B, under its credit of {STREAM_CREDIT} B: its window was never full ({sent} B in all)"
    );
    assert!(
        growth < term,
        "the node grew {growth} B for one-byte frames, over the transport term of {term} B"
    );
}
