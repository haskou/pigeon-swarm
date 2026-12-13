// SPDX-License-Identifier: AGPL-3.0-only
//! The directory charter is not `Copy`: a minted value moves (E0382).
use pigeon_directory_charter::DirectoryCharter;

fn main() {
    let charter = DirectoryCharter::mint();
    let moved = charter;
    let again = charter;
    let _ = (moved, again);
}
