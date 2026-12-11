// SPDX-License-Identifier: AGPL-3.0-only
//! The one opener of a bus takes the checked stream, never a socket whose peer
//! nobody checked: a raw `UnixStream` does not compile.
use std::os::unix::net::UnixStream;

use pigeon_secret_bus::{BusError, run_on_bus};

fn probe(stream: UnixStream) {
    let _ = run_on_bus(stream, |_bus| async { Ok::<(), BusError>(()) });
}

fn main() {}
