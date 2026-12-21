// SPDX-License-Identifier: AGPL-3.0-only
//! The twin of the `key_protection_charter_*` cases: `pigeon-key-protection`, the one crate
//! whose normal edge turns on the feature `mint` (ADR 0004 section 13.3), makes a charter with
//! `KeyProtectionCharter::mint` and lends it by reference, so the cases fail for the forbidden
//! shapes alone.

use pigeon_key_protection_charter::KeyProtectionCharter;

fn lends(charter: &KeyProtectionCharter) -> &KeyProtectionCharter {
    charter
}

fn main() {
    let charter = KeyProtectionCharter::mint();
    let _ = lends(&charter);
}
