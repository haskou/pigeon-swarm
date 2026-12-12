// SPDX-License-Identifier: AGPL-3.0-only
//! A node key target gives no path back: no getter reaches the file it names.
use pigeon_platform::data_dir::DataDirLock;
use pigeon_platform::key_files::{NewNodeKey, NodeInstanceName};

fn probe(lock: &mut DataDirLock) {
    let key = NewNodeKey::Identity(NodeInstanceName::public());
    let target = lock.create_target(&key);
    let _path = target.path();
}

fn main() {}
