// SPDX-License-Identifier: AGPL-3.0-only
//! A target holds the exclusive borrow of the lock, so no second target, and no
//! read through the lock, exists while a target is alive.
use pigeon_platform::data_dir::DataDirLock;
use pigeon_platform::key_files::{NewNodeKey, NodeInstanceName};

fn probe(lock: &mut DataDirLock) {
    let key = NewNodeKey::Identity(NodeInstanceName::public());
    let first = lock.create_target(&key);
    let second = lock.proof_target();
    drop((first, second));
}

fn main() {}
