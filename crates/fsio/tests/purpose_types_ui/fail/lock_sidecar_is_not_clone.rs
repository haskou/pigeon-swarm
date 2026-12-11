// SPDX-License-Identifier: AGPL-3.0-only
//! An opened lock sidecar (made only by `lock::open_lock_sidecar`) cannot be duplicated, so one value reaches one use.
use pigeon_fsio::lock::LockSidecar;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<LockSidecar>();
}
