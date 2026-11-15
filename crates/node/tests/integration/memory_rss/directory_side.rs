// SPDX-License-Identifier: AGPL-3.0-only
//! The directory side of the memory bound (ADR 0021 section 2.14): the Put-side
//! pattern on `/pigeon/directory/0`, held to the directory read budget.

use super::{
    BASELINE, CONNECTIONS, STREAM_CREDIT, STREAMS_PER_CONNECTION, WAVE,
    fill::{FillCodec, fill_the_node},
    peak_resident_bytes,
};
use crate::common::NodeProcess;

use std::sync::Arc;

use pigeon_net::directory::request_cap as directory_request_cap;
use pigeon_platform::data_dir::private_tempdir;

/// The default `--directory-read-budget-mib` in bytes.
const DIRECTORY_READ_BUDGET: usize = 32 << 20;

/// The bound of the directory side of ADR 0021 section 2.14 for the pattern of
/// [`rss_of_stalled_directory_streams_stays_under_the_directory_budgets`]: the
/// terms it exercises, as `put_side_bound` does for the mailbox. Two read
/// budgets (the buffer of a read doubles), the inline refusals, the decode
/// copies, one wave of windows and the baseline.
fn directory_side_bound(cap: usize) -> usize {
    let inline_refusals = CONNECTIONS * STREAMS_PER_CONNECTION * 56;
    let decode_copies = 64 * cap;
    let wave_windows = WAVE * STREAMS_PER_CONNECTION * STREAM_CREDIT;
    2 * DIRECTORY_READ_BUDGET + inline_refusals + decode_copies + wave_windows + BASELINE
}

/// The first byte of the directory request with the largest cap, and that cap:
/// the request that costs the node the most to hold.
fn largest_directory_request() -> (u8, usize) {
    (0..=u8::MAX)
        .filter_map(|tag| directory_request_cap(tag).ok().map(|cap| (tag, cap)))
        .max_by_key(|(_, cap)| *cap)
        .expect("the directory has request tags")
}

#[ignore = "opens 512 connections and about 8 000 streams; run on demand in release"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rss_of_stalled_directory_streams_stays_under_the_directory_budgets() {
    let (tag, cap) = largest_directory_request();
    let dir = private_tempdir().unwrap();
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

    // The same pattern as the Put side, on `/pigeon/directory/0`: every stalled
    // stream starts the largest request and stops a byte short of its cap, so
    // the node is still reading when the client stops writing.
    let stalled = FillCodec {
        len: cap - 1,
        finish: false,
        first_byte: tag,
        directory: true,
        finished: Arc::default(),
    };
    let past_the_cap = FillCodec {
        len: cap + 64 * 1024,
        finish: true,
        ..stalled.clone()
    };
    let mut clients = fill_the_node(&address, stalled, past_the_cap).await;

    let peak = peak_resident_bytes(node.pid());
    let bound = directory_side_bound(cap);
    let unbudgeted = CONNECTIONS * STREAMS_PER_CONNECTION * (cap - 1);
    println!(
        "VmHWM of the node: before {before} B, after {peak} B ({} MiB); the bound of this pattern is {bound} B ({} MiB); \
         the same pattern with no budget would hold {} MiB of requests",
        peak >> 20,
        bound >> 20,
        unbudgeted >> 20,
    );
    assert!(
        bound < unbudgeted,
        "the bound must sit below what the pattern holds without the budget, or it proves nothing"
    );
    assert!(
        peak < bound,
        "the node's peak resident memory {peak} B is over the stated bound {bound} B"
    );
    clients.abort_all();
}
