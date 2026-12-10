// SPDX-License-Identifier: AGPL-3.0-only
//! A created data directory (made only by `data_dir::create_private_dir`) is never built by hand: only its one minting call makes one.
use pigeon_fsio::data_dir::CreatedDir;

fn main() {
    let _forged = CreatedDir {};
}
