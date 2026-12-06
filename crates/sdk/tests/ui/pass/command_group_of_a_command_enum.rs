// SPDX-License-Identifier: AGPL-3.0-only
//! The control of `command_group_that_is_not_a_command_enum`: the same macro, included the same way,
//! accepts a group that is an enum `commands!` wrote, so the failure cannot be the harness.
#![allow(
    dead_code,
    unused_macros,
    unused_imports,
    reason = "the case includes the whole classification file and calls one macro of it"
)]

// The directory of the module is the source folder of the handle, so `wire` is the one file of the crate.
#[path = "../../../src/handle"]
mod handle {
    pub(crate) mod wire;
}

use handle::wire::{Wire, commands};

/// The caller's channel wrapper, as the macro expects it: its value is classed.
struct Reply<T: Wire>(T);

handle::wire::wire_public!(u8);

commands! {
    enum Inner {
        Code { number: u8 } -> u8,
    }
}

commands! {
    enum Outer {
        Other { number: u8 } -> u8,
    }
    groups {
        Group(Inner),
    }
}

fn main() {}
