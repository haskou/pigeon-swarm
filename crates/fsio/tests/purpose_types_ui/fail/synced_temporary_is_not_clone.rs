// SPDX-License-Identifier: AGPL-3.0-only
//! A synced temporary (made only by `NewFile::write_and_sync`) cannot be duplicated, so one value reaches one use.
use pigeon_fsio::barrier::SyncedTemporary;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<SyncedTemporary>();
}
