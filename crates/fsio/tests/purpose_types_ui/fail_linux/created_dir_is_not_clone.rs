// SPDX-License-Identifier: AGPL-3.0-only
//! A created data directory (made only by `data_dir::create_private_dir`) cannot be duplicated, so one value reaches one use.
use pigeon_fsio::data_dir::CreatedDir;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<CreatedDir>();
}
