// SPDX-License-Identifier: AGPL-3.0-only
//! A bus is one operation's connection with one owner pin: it cannot be
//! duplicated.
use pigeon_secret_bus::Bus;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<Bus>();
}
