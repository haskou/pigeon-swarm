// SPDX-License-Identifier: AGPL-3.0-only
//! A `Slot` holds only a classed type: a type that neither macro classed does not fit (E0277).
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

struct Unclassed;

fn field(_slot: handle::wire::Slot<Unclassed>) {}

fn main() {}
