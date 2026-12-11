// SPDX-License-Identifier: AGPL-3.0-only
//! A new owner-only file (made only by `owner_only::create_new`) cannot be duplicated, so one value reaches one use.
use pigeon_fsio::owner_only::NewFile;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<NewFile>();
}
