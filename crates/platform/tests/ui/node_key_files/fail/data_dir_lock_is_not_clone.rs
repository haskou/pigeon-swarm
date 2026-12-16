// SPDX-License-Identifier: AGPL-3.0-only
//! The held lock of a data directory cannot be duplicated, so one lock is one handle.
use pigeon_platform::data_dir::DataDirLock;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<DataDirLock>();
}
