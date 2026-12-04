// SPDX-License-Identifier: AGPL-3.0-only
//! `wire_secret!` refuses a type that implements `Debug`: it would print in a log line (E0283).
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

#[derive(Debug)]
struct Printable;

handle::wire::wire_secret!(Printable);

fn main() {}
