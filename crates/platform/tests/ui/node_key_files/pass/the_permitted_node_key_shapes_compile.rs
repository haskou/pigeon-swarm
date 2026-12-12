// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the failing node key cases: the permitted call shapes
//! compile, so a failure there is the shape and not the harness.
use pigeon_platform::data_dir::{DataDirLock, check_locked, prepare_locked};
use pigeon_platform::key_files::{
    NewNodeKey, NodeInstanceName, NodeKeyFile, create_node_key_file, create_node_key_or_read,
    create_operator_key_file, read_operator_key, read_sealed_node_file, replace_node_proof,
};
use pigeon_platform::locked_memory::LockedBytes;
use std::path::Path;

fn start(data_dir: &Path, key_file: &Path) {
    let Ok(_key) = read_operator_key(key_file, data_dir) else {
        return;
    };
    let Ok((_directory, mut lock)) = prepare_locked(data_dir) else {
        return;
    };
    let _checked = check_locked(data_dir);
    write_and_read(&mut lock);
}

fn write_and_read(lock: &mut DataDirLock) {
    let Ok(instance) = NodeInstanceName::new("public") else {
        return;
    };
    let file = NodeKeyFile::NodeSecret(instance.clone());
    let _sealed = read_sealed_node_file(lock, &file);
    let key = NewNodeKey::Identity(instance);
    let _created = create_node_key_file(lock.create_target(&key), b"sealed");
    let _raced = create_node_key_or_read(lock, &key, b"sealed");
    let _proof = replace_node_proof(lock.proof_target(), &[0; 9]);
}

fn host_command(path: &Path, data_dir: &Path, key: &LockedBytes<32>) {
    let _ = create_operator_key_file(path, data_dir, key);
}

fn main() {}
