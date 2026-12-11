// SPDX-License-Identifier: AGPL-3.0-only
//! The one opener of a bus takes the checked stream, never a descriptor whose
//! peer nobody checked: a raw `OwnedFd` does not compile.
use std::os::fd::OwnedFd;

use pigeon_secret_bus::{BusError, run_on_bus};

fn probe(socket: OwnedFd) {
    let _ = run_on_bus(socket, |_bus| async { Ok::<(), BusError>(()) });
}

fn main() {}
