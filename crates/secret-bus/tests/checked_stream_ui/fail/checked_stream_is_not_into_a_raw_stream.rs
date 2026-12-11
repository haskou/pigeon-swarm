// SPDX-License-Identifier: AGPL-3.0-only
//! A checked stream does not turn back into a socket: no byte reaches the bus
//! except through `Bus::call` and its owner pin.
use std::os::unix::net::UnixStream;

use pigeon_secret_bus::CheckedBusStream;

fn probe(stream: CheckedBusStream) -> UnixStream {
    stream.into()
}

fn main() {}
