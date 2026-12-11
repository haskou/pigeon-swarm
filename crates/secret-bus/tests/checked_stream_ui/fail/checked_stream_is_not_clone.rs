// SPDX-License-Identifier: AGPL-3.0-only
//! A checked stream cannot be duplicated, so one peer check opens one bus.
use pigeon_secret_bus::CheckedBusStream;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<CheckedBusStream>();
}
