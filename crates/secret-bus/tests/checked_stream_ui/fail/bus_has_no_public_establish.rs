// SPDX-License-Identifier: AGPL-3.0-only
//! The handshake runs only inside `run_on_bus`, on its scoped worker under the
//! operation deadline: `Bus::establish` is not reachable from outside the
//! crate, not even with a checked stream in hand.
use pigeon_secret_bus::{Bus, CheckedBusStream};

fn probe(stream: CheckedBusStream) {
    let _ = Bus::establish(stream);
}

fn main() {}
