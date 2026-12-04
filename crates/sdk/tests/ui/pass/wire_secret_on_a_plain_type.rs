// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the `wire_*` cases: the same file included the same way classes a type with
//! neither `Debug` nor `Display` as secret, so the failures cannot be the harness.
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

struct Plain(Vec<u8>);

handle::wire::wire_secret!(Plain);

fn field(_slot: handle::wire::Slot<Plain>) {}

fn main() {}
