// SPDX-License-Identifier: AGPL-3.0-only
//! A create of a node key file takes a target minted from the held lock of the
//! data directory: a path does not compile.
use pigeon_platform::key_files::create_node_key_file;
use std::path::Path;

fn main() {
    let _ = create_node_key_file(Path::new("data/identity.public.v1"), b"sealed");
}
