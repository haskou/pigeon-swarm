// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the `handle_linking_*` cases: the same file, included the same way, classes the two
//! secret types of the linking commands as secret, so the failures cannot be the harness.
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

handle::wire::wire_secret!(pigeon_sdk::GatePassword);
handle::wire::wire_secret!(pigeon_sdk::LinkingCodeText);
handle::wire::wire_secret!(pigeon_sdk::NewPassword);

fn field(
    _password: handle::wire::Slot<pigeon_sdk::GatePassword>,
    _code: handle::wire::Slot<pigeon_sdk::LinkingCodeText>,
) {
}

fn main() {}
