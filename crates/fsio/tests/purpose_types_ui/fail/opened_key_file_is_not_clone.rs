// SPDX-License-Identifier: AGPL-3.0-only
//! An opened key file cannot be duplicated, so one open has one read position and one owner.
use pigeon_fsio::key_file::OpenedKeyFile;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<OpenedKeyFile>();
}
