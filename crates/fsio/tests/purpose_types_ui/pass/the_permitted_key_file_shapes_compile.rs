// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the failing key-file cases: the permitted call shapes
//! compile, so a failure there is the shape and not the harness.
use pigeon_fsio::key_file::{KeyFileFacts, OpenedKeyFile, open_no_follow};
use pigeon_fsio::lock::{LockSidecar, open_data_dir_lock};
use pigeon_fsio::owner_only::create_new;
use std::io;
use std::path::Path;

fn read_an_operator_key(path: &Path, block: &mut [u8; 32]) -> io::Result<KeyFileFacts> {
    let mut opened: OpenedKeyFile = open_no_follow(path)?;
    let facts = opened.facts()?;
    opened.read_exact_into(block)?;
    let _longer: bool = opened.read_one_more()?;
    Ok(facts)
}

fn read_a_sealed_file(path: &Path) -> io::Result<Vec<u8>> {
    open_no_follow(path)?.read_at_most(319)
}

fn lock_a_data_directory(directory: &Path) -> io::Result<LockSidecar> {
    open_data_dir_lock(directory)
}

fn create_and_keep(path: &Path, bytes: &[u8]) -> io::Result<()> {
    create_new(path)?.write_sync_and_keep(bytes)
}

fn main() {}
