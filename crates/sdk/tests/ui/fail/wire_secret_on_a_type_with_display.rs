// SPDX-License-Identifier: AGPL-3.0-only
//! `wire_secret!` refuses a type that implements `Display` (E0283).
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

struct Printable;

impl std::fmt::Display for Printable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("printable")
    }
}

handle::wire::wire_secret!(Printable);

fn main() {}
