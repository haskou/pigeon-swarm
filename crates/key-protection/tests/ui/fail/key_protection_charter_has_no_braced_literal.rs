// SPDX-License-Identifier: AGPL-3.0-only
//! The private field of the key protection charter cannot be named in a braced literal
//! either (E0451).

use pigeon_key_protection_charter::KeyProtectionCharter;

fn main() {
    let _ = KeyProtectionCharter { 0: () };
}
