// SPDX-License-Identifier: AGPL-3.0-only
//! The private field of the directory charter cannot be named in a braced
//! literal either (E0451): even the seam crate, which depends on its crate,
//! gets one only from `DirectoryCharter::mint`.

fn main() {
    let _ = pigeon_directory_charter::DirectoryCharter { 0: () };
}
