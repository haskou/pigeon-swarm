// SPDX-License-Identifier: AGPL-3.0-only
//! A new owner-only file (made only by `owner_only::create_new`) is never built by hand: only its one minting call makes one.
use pigeon_fsio::owner_only::NewFile;

fn main() {
    let _forged = NewFile {};
}
