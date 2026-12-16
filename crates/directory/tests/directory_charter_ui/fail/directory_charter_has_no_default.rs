// SPDX-License-Identifier: AGPL-3.0-only
//! The directory charter has no `Default` (E0599), the constructor that a
//! generic function could reach by inference from the signature of the
//! constructor of a fetched list.
use pigeon_directory_charter::DirectoryCharter;

fn main() {
    let _ = DirectoryCharter::default();
}
