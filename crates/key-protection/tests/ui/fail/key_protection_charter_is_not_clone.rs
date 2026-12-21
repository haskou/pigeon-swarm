// SPDX-License-Identifier: AGPL-3.0-only
//! The key protection charter is not `Clone` (E0599): a lent charter is not copied out of
//! its borrow into a value that outlives the call.

use pigeon_key_protection_charter::KeyProtectionCharter;

fn main() {
    let charter = KeyProtectionCharter::mint();
    let _ = charter.clone();
}
