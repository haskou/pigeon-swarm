// SPDX-License-Identifier: AGPL-3.0-only
//! A bus is never built by hand around a connection made elsewhere: its fields
//! are private, so only the handshake of `run_on_bus` makes one.
use pigeon_secret_bus::Bus;

fn main() {
    let _forged = Bus {};
}
