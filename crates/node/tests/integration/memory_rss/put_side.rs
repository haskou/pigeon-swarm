// SPDX-License-Identifier: AGPL-3.0-only
//! The Put side of the memory bound (ADR 0021 section 2.14): stalled full-size
//! `Put` streams on `/pigeon/mailbox/1`, held to the read budget.

use super::{
    BASELINE, CONNECTIONS, STREAMS_PER_CONNECTION, WAVE,
    fill::{FillCodec, fill_the_node},
    peak_resident_bytes,
};
use crate::common::NodeProcess;

use std::sync::Arc;

use pigeon_platform::data_dir::private_tempdir;
use pigeon_proto::mailbox_v1::limits::MAX_REQUEST_BYTES;

/// The bytes of one stalled request: a full-size `Put` less one byte, so the
/// node is still reading when the client stops writing.
const STALLED_BYTES: usize = MAX_REQUEST_BYTES - 1;
/// The bytes of a request past the cap, which the node reads `cap + 1` of.
const PAST_THE_CAP_BYTES: usize = MAX_REQUEST_BYTES + 64 * 1024;
/// The default read budget in bytes (`--mailbox-read-budget-mib`).
const READ_BUDGET: usize = 128 << 20;

/// The bound of ADR 0021 section 2.14, in bytes, for the Put-side pattern: only
/// the terms this pattern exercises. Two read budgets (a read buffer grows by
/// doubling, so the memory behind a reserve is at most twice the reserve), the
/// inline refusals, the decode copies, the wave term and the baseline. The wave
/// term is the yamux windows of the refused streams in flight: the node drops a
/// refused stream after its first byte, so the windows of the 8 064 streams are
/// not held together, but one wave of clients (`WAVE` connections of
/// `STREAMS_PER_CONNECTION` streams, 256 KiB of credit each) is, 256 MiB. Not in
/// it: `SB` (no answer is built) and the directory term (no directory stream is
/// opened). The same pattern with no read budget holds `CONNECTIONS x
/// STREAMS_PER_CONNECTION x` about 262 KiB, about 2 GiB, so this bound, about
/// 592 MiB, sits below what a node without the budget reaches
/// (`unbudgeted_put_side_bytes`).
fn put_side_bound() -> usize {
    let inline_refusals = CONNECTIONS * STREAMS_PER_CONNECTION * 56;
    let decode_copies = 64 * MAX_REQUEST_BYTES;
    let wave_windows = WAVE * STREAMS_PER_CONNECTION * (256 << 10);
    2 * READ_BUDGET + inline_refusals + decode_copies + wave_windows + BASELINE
}

/// What the Put-side pattern holds when no budget refuses a stream: every
/// stream keeps the bytes it wrote, at most one stalled request each.
const fn unbudgeted_put_side_bytes() -> usize {
    CONNECTIONS * STREAMS_PER_CONNECTION * STALLED_BYTES
}

#[ignore = "opens 512 connections and about 8 000 streams; run on demand in release"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rss_stays_under_the_stated_bound_at_512_connections() {
    let dir = private_tempdir().unwrap();
    // One address, so the prefix limits are raised to the connection limit: the
    // test is about the memory of 512 connections, not about who may open them.
    let node = NodeProcess::spawn(
        dir.path(),
        &[
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--max-incoming-per-prefix",
            "512",
            "--max-connections-per-peer",
            "512",
        ],
    );
    let address = node.listen_addr("/tcp/");
    let before = peak_resident_bytes(node.pid());

    let stalled = FillCodec {
        len: STALLED_BYTES,
        finish: false,
        first_byte: 0,
        directory: false,
        finished: Arc::default(),
    };
    let past_the_cap = FillCodec {
        len: PAST_THE_CAP_BYTES,
        finish: true,
        ..stalled.clone()
    };
    let mut clients = fill_the_node(&address, stalled, past_the_cap).await;

    let peak = peak_resident_bytes(node.pid());
    let bound = put_side_bound();
    println!(
        "VmHWM of the node: before {before} B, after {peak} B ({} MiB); the bound of this pattern is {bound} B ({} MiB); \
         the same pattern with no budget would hold {} MiB",
        peak >> 20,
        bound >> 20,
        unbudgeted_put_side_bytes() >> 20,
    );
    assert!(
        bound < unbudgeted_put_side_bytes(),
        "the bound must sit below what the pattern holds without the budget, or it proves nothing"
    );
    assert!(
        peak < bound,
        "the node's peak resident memory {peak} B is over the stated bound {bound} B"
    );
    clients.abort_all();
}
