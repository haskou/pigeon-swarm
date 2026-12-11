// SPDX-License-Identifier: AGPL-3.0-only
//! A new file removes only itself, once: `discard` takes it by value, so no
//! second removal can hit a file another creator made at the same name.
use pigeon_fsio::owner_only::NewFile;

fn probe(file: NewFile) {
    let _ = file.discard();
    let _ = file.discard();
}

fn main() {}
