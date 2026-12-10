// SPDX-License-Identifier: AGPL-3.0-only
//! A new owner-only file (made only by `owner_only::create_new`) has no default value: only its one minting call makes one.
use pigeon_fsio::owner_only::NewFile;

fn needs_default<T: Default>() {}

fn main() {
    needs_default::<NewFile>();
}
