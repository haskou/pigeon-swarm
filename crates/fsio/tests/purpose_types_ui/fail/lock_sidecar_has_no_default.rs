// SPDX-License-Identifier: AGPL-3.0-only
//! An opened lock sidecar (made only by `lock::open_lock_sidecar`) has no default value: only its one minting call makes one.
use pigeon_fsio::lock::LockSidecar;

fn needs_default<T: Default>() {}

fn main() {
    needs_default::<LockSidecar>();
}
