// SPDX-License-Identifier: AGPL-3.0-only
//! A created data directory (made only by `data_dir::create_private_dir`) has no default value: only its one minting call makes one.
use pigeon_fsio::data_dir::CreatedDir;

fn needs_default<T: Default>() {}

fn main() {
    needs_default::<CreatedDir>();
}
