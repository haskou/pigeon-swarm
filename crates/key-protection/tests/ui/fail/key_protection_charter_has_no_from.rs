// SPDX-License-Identifier: AGPL-3.0-only
//! The key protection charter has no `From` (E0277): no conversion of a unit, or of any
//! other value, makes one.

use pigeon_key_protection_charter::KeyProtectionCharter;

fn main() {
    let _: KeyProtectionCharter = ().into();
}
