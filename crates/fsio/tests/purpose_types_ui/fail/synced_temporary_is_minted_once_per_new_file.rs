// SPDX-License-Identifier: AGPL-3.0-only
//! One new file makes one synced temporary: `write_and_sync` takes the file
//! by value, so a second write of other bytes into it does not compile.
use pigeon_fsio::owner_only::NewFile;

fn probe(file: NewFile) {
    let _ = file.write_and_sync(b"first");
    let _ = file.write_and_sync(b"second");
}

fn main() {}
