// SPDX-License-Identifier: AGPL-3.0-only
//! The resident memory of a `pigeon-node` process under the worst cases of the
//! mailbox and directory protocols that the byte budgets allow, against the bound
//! of ADR 0021 section 2.14 ("Memory bound of `/pigeon/mailbox/1`"). Not run with
//! the suite (hundreds of connections and thousands of streams): run on demand, in
//! release (through `clippy-driver`: a plain release build of the node binary is a compile
//! error), on the machine whose figures the ADR names:
//! `./dev bash tools/dev/product-artifact-check.sh wrap cargo test --release -p pigeon-node
//! --test integration -- rss_ --ignored --nocapture --test-threads 1`
//!
//! The figure is the peak (`VmHWM`) of the node, read from `/proc/<pid>/status`; a
//! missing line fails the test, so it never passes without a number. The tests that
//! fill the byte budgets start the node with 512 incoming connections and 16 streams
//! per protocol (`stress_flags`), because at the defaults the streams are about as
//! many as the budgets admit.
//!
//! Put side, `Get` side, directory side and the transport term each hold the peak to
//! the matching term of the ADR; the test names state which.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use crate::common::NodeProcess;

mod directory_side;
mod fill;
mod get_side;
mod page_caches;
mod private_networks;
mod put_side;
mod transport;

/// Connections the node admits, and streams it admits on each protocol, in the
/// stress configuration of the tests that fill the budgets (set by
/// [`stress_flags`]).
const CONNECTIONS: usize = 512;
const STREAMS_PER_CONNECTION: usize = 16;

/// The flags of the stress configuration: [`CONNECTIONS`] incoming connections,
/// as many per source prefix and per peer (one address and a few keys open them
/// all), [`STREAMS_PER_CONNECTION`] streams on each protocol, and a handshake pool
/// that admits a whole [`WAVE`] from that address. The IPv6 caps do not act on these
/// clients: the node only starts when they are not below the share of a prefix.
fn stress_flags() -> Vec<String> {
    let connections = CONNECTIONS.to_string();
    let wave = WAVE.to_string();
    // Each pool must be above 8 times the handshake share of a prefix.
    let pool = (8 * WAVE + 1).to_string();
    [
        ("--max-incoming-connections", connections.clone()),
        ("--max-incoming-per-prefix", connections.clone()),
        ("--max-incoming-per-ipv6-48", connections.clone()),
        ("--max-incoming-per-ipv6-32", connections.clone()),
        ("--max-connections-per-peer", connections),
        ("--max-pending-incoming", pool.clone()),
        ("--max-pending-quic-incoming", pool),
        ("--max-pending-per-prefix", wave.clone()),
        ("--max-pending-per-ipv6-48", wave.clone()),
        ("--max-pending-per-ipv6-32", wave),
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
/// Clients that connect at once: the handshakes that one address may hold in the
/// stress configuration.
const WAVE: usize = 64;
/// What a process holds besides the terms of the bound: the runtime, the
/// database, the code. A margin, not a measurement.
const BASELINE: usize = 64 << 20;
/// The credit `yamux` gives a stream, and the receive window of one.
const STREAM_CREDIT: usize = pigeon_net::transport::STREAM_CREDIT_BYTES as usize;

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
