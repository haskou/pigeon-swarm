// SPDX-License-Identifier: AGPL-3.0-only
//! The key protection charter has no `Default` (E0277), the constructor trait a generic
//! function could reach by inference from the signature of a gated item.

use pigeon_key_protection_charter::KeyProtectionCharter;

fn main() {
    let _: KeyProtectionCharter = Default::default();
}
