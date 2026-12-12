// SPDX-License-Identifier: AGPL-3.0-only
//! A node key target is spent by the write it is given to.
use pigeon_platform::data_dir::DataDirLock;
use pigeon_platform::key_files::{NewNodeKey, NodeInstanceName, create_node_key_file};

fn probe(lock: &mut DataDirLock) {
    let key = NewNodeKey::Identity(NodeInstanceName::public());
    let target = lock.create_target(&key);
    let _ = create_node_key_file(target, b"sealed");
    let _ = create_node_key_file(target, b"sealed");
}

fn main() {}
