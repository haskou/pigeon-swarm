// SPDX-License-Identifier: AGPL-3.0-only
//! The directory charter has a private field: its tuple constructor is private
//! (E0603), so a charter comes only from `DirectoryCharter::mint`.

fn main() {
    let _ = pigeon_directory_charter::DirectoryCharter(());
}
