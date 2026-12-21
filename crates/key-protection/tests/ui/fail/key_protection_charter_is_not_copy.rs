// SPDX-License-Identifier: AGPL-3.0-only
//! The key protection charter is not `Copy`: a minted value moves (E0382).

use pigeon_key_protection_charter::KeyProtectionCharter;

fn main() {
    let charter = KeyProtectionCharter::mint();
    let moved = charter;
    let again = charter;
    let _ = (moved, again);
}
