// SPDX-License-Identifier: AGPL-3.0-only
//! An opened key file has no default value: only its one open makes one.
use pigeon_fsio::key_file::OpenedKeyFile;

fn needs_default<T: Default>() {}

fn main() {
    needs_default::<OpenedKeyFile>();
}
