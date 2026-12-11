// SPDX-License-Identifier: AGPL-3.0-only
//! A checked stream has no default value: only the peer check mints one.
use pigeon_secret_bus::CheckedBusStream;

fn needs_default<T: Default>() {}

fn main() {
    needs_default::<CheckedBusStream>();
}
