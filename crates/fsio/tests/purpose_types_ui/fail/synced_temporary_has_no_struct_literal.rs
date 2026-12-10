// SPDX-License-Identifier: AGPL-3.0-only
//! A synced temporary (made only by `NewFile::write_and_sync`) is never built by hand: only its one minting call makes one.
use pigeon_fsio::barrier::SyncedTemporary;

fn main() {
    let _forged = SyncedTemporary {};
}
