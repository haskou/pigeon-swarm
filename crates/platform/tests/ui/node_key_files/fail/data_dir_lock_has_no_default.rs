// SPDX-License-Identifier: AGPL-3.0-only
//! The held lock of a data directory has no default value: only the locked prepare and check make one.
use pigeon_platform::data_dir::DataDirLock;

fn needs_default<T: Default>() {}

fn main() {
    needs_default::<DataDirLock>();
}
