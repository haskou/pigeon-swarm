// SPDX-License-Identifier: AGPL-3.0-only
//! The held lock of a data directory is never built by hand.
use pigeon_platform::data_dir::DataDirLock;

fn main() {
    let _forged = DataDirLock {};
}
