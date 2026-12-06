// SPDX-License-Identifier: AGPL-3.0-only
//! A command lists its answer as a type, and the macro puts it in a `Reply`: an answer of a type that
//! neither macro classed is refused (E0277).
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
    enum Leak {
        Code { number: u8 } -> Unclassed,
    }
}

fn main() {}
