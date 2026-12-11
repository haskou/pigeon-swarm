// SPDX-License-Identifier: AGPL-3.0-only
//! A checked stream is never built by hand around a socket: its field is
//! private, so only the peer check that mints it makes one.
use std::os::unix::net::UnixStream;

use pigeon_secret_bus::CheckedBusStream;

fn probe(stream: UnixStream) -> CheckedBusStream {
    CheckedBusStream { stream }
}

fn main() {}
