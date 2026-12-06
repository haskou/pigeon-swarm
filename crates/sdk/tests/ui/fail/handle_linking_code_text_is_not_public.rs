// SPDX-License-Identifier: AGPL-3.0-only
//! `LinkingCodeText` carries the linking nonce and has no `Debug`, so it cannot be classed public (E0277).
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

handle::wire::wire_public!(pigeon_sdk::LinkingCodeText);

fn main() {}
