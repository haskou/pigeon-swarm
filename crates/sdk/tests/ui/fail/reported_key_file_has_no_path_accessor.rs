// SPDX-License-Identifier: AGPL-3.0-only
//! A `ReportedKeyFile` has no `Deref` to a path and no accessor that returns
//! one, so a caller cannot turn what it was shown into a file to open, rewrite
//! or remove (card PS-862, SL-PS842H; kills mutant m6).
use pigeon_store::key_files::KeyFiles;

fn probe(files: &KeyFiles<'_>) {
    for (reported, _owner_only) in files.owner_only_modes(0x01) {
        let _ = reported.as_path();
        let _ = reported.exists();
        let _ = reported.to_path_buf();
    }
}

fn main() {}
