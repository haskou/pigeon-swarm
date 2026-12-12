// SPDX-License-Identifier: AGPL-3.0-only
//! The open of the lock sidecar of a data directory takes the directory and
//! nothing else: no caller passes a flag or a mode, and the name is fixed.
use pigeon_fsio::lock::open_data_dir_lock;
use std::path::Path;

fn main() {
    let _ = open_data_dir_lock(Path::new("data"), 0o666);
}
