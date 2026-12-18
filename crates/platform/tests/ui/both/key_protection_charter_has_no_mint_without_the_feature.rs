// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-platform` depends on the key protection charter without its feature `mint` (ADR 0004
//! section 13.3), and nothing in its build turns the feature on: the one constructor of a charter
//! does not exist here (E0599), so this crate takes a charter and never makes one.
use pigeon_key_protection_charter::KeyProtectionCharter;

fn main() {
    let _ = KeyProtectionCharter::mint();
}
