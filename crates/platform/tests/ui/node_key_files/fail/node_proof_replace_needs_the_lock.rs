// SPDX-License-Identifier: AGPL-3.0-only
//! The replace of the proof file takes a target minted from the held lock of
//! the data directory: a path does not compile.
use pigeon_platform::key_files::replace_node_proof;
use std::path::Path;

fn main() {
    let _ = replace_node_proof(Path::new("data/node-proof.public.v1"), &[0; 9]);
}
