// SPDX-License-Identifier: AGPL-3.0-only
//! A checked stream has one mint, the peer check of `open_checked_stream`: a
//! descriptor whose peer nobody checked does not convert into one.
use std::os::fd::OwnedFd;

use pigeon_secret_bus::CheckedBusStream;

fn probe(socket: OwnedFd) -> CheckedBusStream {
    socket.into()
}

fn main() {}
