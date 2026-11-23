// SPDX-License-Identifier: AGPL-3.0-only
//! The resident memory of a `pigeon-node` process under the worst cases of
//! `/pigeon/mailbox/1` that the byte budgets allow, against the bound stated in
//! ADR 0021 section 2.14 ("Memory bound of `/pigeon/mailbox/1`"). Not run with
//! the suite: the first test opens 512 connections and about 8 000 streams, so
//! both are run on demand, in release, on the machine whose figures the ADR
//! names:
//!
//! `./dev cargo test --release -p pigeon-node --test integration -- rss_ --ignored --nocapture`
//!
//! The figure is the peak (`VmHWM`) of the node process, read from
//! `/proc/<pid>/status`; where that file has no such line the test fails with a
//! message that says so, never passes without a number.
//!
//! **Stress configuration.** The tests that fill the byte budgets (Put side,
//! directory side, `Get` side) start the node with 512 incoming connections and
//! 16 streams per protocol, the former defaults, set by flag (`stress_flags`):
//! at the defaults (128 connections, 4 streams) the streams are about as many
//! as the budgets admit, so the budgets would not be what the test exercises.
//! The transport test uses the same stress cap, so its `V - 4` is 32 streams, as on 2026-11-15.
//!
//! **Put side** (`rss_stays_under_the_stated_bound_at_512_connections`): 512
//! clients on one address each open 16 streams (the stream cap) that carry a
//! full-size `Put` less one byte and never end, so the node holds the read
//! reserve of every stream the budget admits and the bytes behind it; a second
//! group sends a request past the cap and closes, which is read up to `cap + 1`
//! bytes and refused, and gives its reserve back. The bound it is held to is the
//! terms this pattern exercises (`put_side_bound`): the transport windows of the
//! streams of one wave of clients that the node has not yet refused, and not the
//! directory term of the ADR, which this pattern does not fill. The same
//! pattern with no budget would hold 8 064 streams of about 262 KiB, about
//! 2 GiB, which is over that bound, so a node without the read budget fails this
//! test.
//!
//! **`Get` side** (`rss_per_reserved_answer_byte_with_stalled_readers`): seven
//! clients on one address each open 16 streams (the stream cap) that carry a
//! signed `Get` of a mailbox with 1 MiB of blobs and never read the answer, so
//! the node holds every answer, encoded, for as long as the write is stuck on
//! the transport window of the stream. That is the response reserve of one
//! source prefix at its share, and the figure is the growth of the peak per
//! reserved byte.
//!
//! **Directory side** (`rss_of_stalled_directory_streams_stays_under_the_directory_budgets`):
//! the Put-side pattern on `/pigeon/directory/0` with the request of the
//! largest cap, held to the directory read budget instead of the mailbox one.
//!
//! **Transport term** (`rss_of_one_byte_frames_at_the_stream_limit_stays_under_the_transport_term`):
//! one connection with `V - 4` streams that negotiate and write one-byte frames
//! to a node whose answers they never read, so the node stops reading and the
//! frames wait in its receive windows. The peak is read once every stream has
//! spent its credit and while every stream is still open, never after a fixed
//! time. It prints `f`, the memory held per byte of credit, and is held to the
//! term of ADR 0021 section 2.14.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use crate::common::NodeProcess;

mod directory_side;
mod fill;
mod get_side;
mod put_side;
mod transport;

/// Connections the node admits, and streams it admits on each protocol, in the
/// stress configuration of the tests that fill the budgets (the former
/// defaults, set by [`stress_flags`]).
const CONNECTIONS: usize = 512;
const STREAMS_PER_CONNECTION: usize = 16;

/// The flags of the stress configuration: [`CONNECTIONS`] incoming connections,
/// as many per source prefix and per peer (one address and a few keys open them
/// all), and [`STREAMS_PER_CONNECTION`] streams on each protocol.
fn stress_flags() -> Vec<String> {
    let connections = CONNECTIONS.to_string();
    [
        ("--max-incoming-connections", connections.clone()),
        ("--max-incoming-per-prefix", connections.clone()),
        ("--max-connections-per-peer", connections),
        (
            "--max-streams-per-connection",
            STREAMS_PER_CONNECTION.to_string(),
        ),
    ]
    .into_iter()
    .flat_map(|(flag, value)| [flag.to_owned(), value])
    .collect()
}

/// A node of the stress configuration listening on `127.0.0.1`, with the
/// further `flags`.
fn spawn_stressed(data_dir: &Path, flags: &[&str]) -> NodeProcess {
    let stress = stress_flags();
    let mut all = vec!["--listen", "/ip4/127.0.0.1/tcp/0"];
    all.extend(stress.iter().map(String::as_str));
    all.extend_from_slice(flags);
    NodeProcess::spawn(data_dir, &all)
}
/// Handshakes the node holds at once is 128; waves of this many stay under it.
const WAVE: usize = 64;
/// What a process holds besides the terms of the bound: the runtime, the
/// database, the code. A margin, not a measurement.
const BASELINE: usize = 64 << 20;
/// The credit `yamux` gives a stream, and the receive window of one.
const STREAM_CREDIT: usize = 256 << 10;

/// The peak resident memory of process `pid` in bytes (`VmHWM`).
fn peak_resident_bytes(pid: u32) -> usize {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .expect("cannot read /proc/<pid>/status: this test needs Linux");
    let line = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .expect("/proc/<pid>/status has no VmHWM line: cannot measure the peak");
    let kib: usize = line
        .split_whitespace()
        .nth(1)
        .and_then(|number| number.parse().ok())
        .expect("a VmHWM line of the form `VmHWM: <number> kB`");
    kib * 1024
}
