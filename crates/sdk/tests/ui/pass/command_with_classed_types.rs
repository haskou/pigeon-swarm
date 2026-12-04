// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the `command_with_*` cases: the same macro, included the same way, accepts classed
//! field and answer types, so the failures cannot be the harness.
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

struct Unclassed;
handle::wire::wire_public!(u8);

commands! {
    enum Classed {
        Code { number: u8 } -> u8,
    }
}

fn main() {}
