// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyProtectionCharter::mint` is not a `const fn` (E0015): no static or constant charter
//! exists that a crate could lend for the life of the process.

use pigeon_key_protection_charter::KeyProtectionCharter;

static CHARTER: KeyProtectionCharter = KeyProtectionCharter::mint();

fn main() {
    let _ = &CHARTER;
}
