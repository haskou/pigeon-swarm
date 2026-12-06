// SPDX-License-Identifier: AGPL-3.0-only
//! A `ReportedKeyFile` is to show, not
//! to act on: it is not `AsRef<Path>`.
use pigeon_store::key_files::KeyFiles;

use std::path::Path;

fn takes_a_path(_: impl AsRef<Path>) {}

fn probe(files: &KeyFiles<'_>) {
    for (reported, _owner_only) in files.owner_only_modes(0x01) {
        takes_a_path(reported);
    }
}

fn main() {}
