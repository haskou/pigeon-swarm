// SPDX-License-Identifier: AGPL-3.0-only
//! An opened lock sidecar (made only by `lock::open_lock_sidecar`) is never built by hand: only its one minting call makes one.
use pigeon_fsio::lock::LockSidecar;

fn main() {
    let _forged = LockSidecar {};
}
