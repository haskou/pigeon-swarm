// SPDX-License-Identifier: AGPL-3.0-only
//! A checked stream lends no descriptor: no byte reaches the bus except
//! through `Bus::call` and its owner pin.
use std::os::fd::AsFd;

use pigeon_secret_bus::CheckedBusStream;

fn needs_as_fd<T: AsFd>() {}

fn main() {
    needs_as_fd::<CheckedBusStream>();
}
