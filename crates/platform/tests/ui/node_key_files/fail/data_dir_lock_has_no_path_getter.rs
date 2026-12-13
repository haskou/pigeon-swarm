// SPDX-License-Identifier: AGPL-3.0-only
//! The held lock of a data directory gives no path to another crate.
use pigeon_platform::data_dir::DataDirLock;

fn probe(lock: &DataDirLock) {
    let _path = lock.directory();
}

fn main() {}
