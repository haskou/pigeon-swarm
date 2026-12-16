// SPDX-License-Identifier: AGPL-3.0-only
//! The store charter is not `Copy`: a minted value moves (E0382).
use pigeon_store_charter::StoreCharter;

fn main() {
    let charter = StoreCharter::mint();
    let moved = charter;
    let again = charter;
    let _ = (moved, again);
}
