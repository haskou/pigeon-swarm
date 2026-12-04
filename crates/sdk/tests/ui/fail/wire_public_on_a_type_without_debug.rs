// SPDX-License-Identifier: AGPL-3.0-only
//! `wire_public!` refuses a type without `Debug`: a public class is one a log may print (E0277).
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

struct Unprintable;

handle::wire::wire_public!(Unprintable);

fn main() {}
