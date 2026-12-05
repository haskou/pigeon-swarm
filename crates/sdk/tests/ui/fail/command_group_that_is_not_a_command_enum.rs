// SPDX-License-Identifier: AGPL-3.0-only
//! A `groups` block holds only an enum that `commands!` wrote, whose fields are all classed: a
//! hand-written enum with a raw field is refused (E0277), so no unclassed type can enter the closed
//! set of commands through a group.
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

/// An enum written by hand: its field was never classed.
enum Raw {
    Leak { bytes: Vec<u8> },
}

commands! {
    enum Outer {
        Code { number: u8 } -> u8,
    }
    groups {
        Hand(Raw),
    }
}

fn main() {}
