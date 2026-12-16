// SPDX-License-Identifier: AGPL-3.0-only
//! The read of a sealed node key file takes the held lock of the data
//! directory: a bare path does not compile.
use pigeon_platform::key_files::{NodeInstanceName, NodeKeyFile, read_sealed_node_file};
use std::path::Path;

fn main() {
    let file = NodeKeyFile::NodeSecret(NodeInstanceName::public());
    let _ = read_sealed_node_file(Path::new("data"), &file);
}
