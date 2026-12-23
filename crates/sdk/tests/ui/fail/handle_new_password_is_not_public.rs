// SPDX-License-Identifier: AGPL-3.0-only
//! `NewPassword` is the new password of a change and has no `Debug`, so it cannot be classed public (E0277):
//! `wire_secret!` is its only class (ADR 0028 section 2.9).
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

handle::wire::wire_public!(pigeon_sdk::NewPassword);

fn main() {}
