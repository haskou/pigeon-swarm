// SPDX-License-Identifier: AGPL-3.0-only
//! The store charter has a private field: its tuple constructor is private
//! (E0603), so a charter comes only from `StoreCharter::mint`.

fn main() {
    let _ = pigeon_store_charter::StoreCharter(());
}
