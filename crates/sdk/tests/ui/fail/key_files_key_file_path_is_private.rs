// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::key_file_path` is private to the store: no caller outside it
//! gets the path of the key file to rewrite or remove (card PS-865, finding
//! E3).
use pigeon_store::key_files::KeyFiles;

fn probe(files: &KeyFiles<'_>) {
    let _ = files.key_file_path();
}

fn main() {}
