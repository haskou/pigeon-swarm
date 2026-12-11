// SPDX-License-Identifier: AGPL-3.0-only
//! A `Bus` exists only on the worker of its operation: an operation that hands
//! its bus back as the answer does not compile, because a `Bus` is not `Send`.
use pigeon_secret_bus::{BusError, CheckedBusStream, run_on_bus};

fn probe(checked: CheckedBusStream) {
    let _ = run_on_bus(checked, |bus| async move { Ok::<_, BusError>(bus) });
}

fn main() {}
