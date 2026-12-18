// SPDX-License-Identifier: AGPL-3.0-only
//! The key protection charter has a private field: a tuple expression does not make one
//! (E0423), even in the crate that may mint it, so a charter comes only from
//! `KeyProtectionCharter::mint`.

use pigeon_key_protection_charter::KeyProtectionCharter;

fn main() {
    let _ = KeyProtectionCharter(());
}
