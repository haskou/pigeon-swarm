// SPDX-License-Identifier: AGPL-3.0-only
//! A synced temporary (made only by `NewFile::write_and_sync`) has no default value: only its one minting call makes one.
use pigeon_fsio::barrier::SyncedTemporary;

fn needs_default<T: Default>() {}

fn main() {
    needs_default::<SyncedTemporary>();
}
