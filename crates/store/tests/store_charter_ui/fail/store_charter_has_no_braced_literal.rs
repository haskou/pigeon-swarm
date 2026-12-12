// SPDX-License-Identifier: AGPL-3.0-only
//! The private field of the store charter cannot be named in a braced literal
//! either (E0451): even the store, which depends on its crate, gets one only
//! from `StoreCharter::mint`.

fn main() {
    let _ = pigeon_store_charter::StoreCharter { 0: () };
}
