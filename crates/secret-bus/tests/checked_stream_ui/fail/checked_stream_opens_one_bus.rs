// SPDX-License-Identifier: AGPL-3.0-only
//! One checked stream opens one bus: `run_on_bus` takes it by value, so a
//! second operation on the same stream does not compile.
use pigeon_secret_bus::{BusError, CheckedBusStream, run_on_bus};

fn probe(stream: CheckedBusStream) {
    let _ = run_on_bus(stream, |_bus| async { Ok::<(), BusError>(()) });
    let _ = run_on_bus(stream, |_bus| async { Ok::<(), BusError>(()) });
}

fn main() {}
