// SPDX-License-Identifier: AGPL-3.0-only
//! A checked stream has one mint, the peer check of `open_checked_stream`: a
//! socket whose peer nobody checked does not convert into one.
use std::os::unix::net::UnixStream;

use pigeon_secret_bus::CheckedBusStream;

fn probe(stream: UnixStream) -> CheckedBusStream {
    stream.into()
}

fn main() {}
