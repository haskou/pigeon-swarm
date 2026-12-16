// SPDX-License-Identifier: AGPL-3.0-only
//! The directory charter is not `Clone` (E0599): an owned value is not copied,
//! and no constructor trait can be reached by inference from a crate without
//! the edge.
use pigeon_directory_charter::DirectoryCharter;

fn copied(charter: DirectoryCharter) -> (DirectoryCharter, DirectoryCharter) {
    (charter.clone(), charter)
}

fn main() {
    let _ = copied;
}
