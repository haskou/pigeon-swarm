// SPDX-License-Identifier: AGPL-3.0-only
//! Test-only: how many real Argon2id derivations the tests of this crate
//! run at the same time (PS-657).
//!
//! Each derivation allocates a matrix of 256 MiB or more (ADR 0002 section
//! 2.1). `cargo nextest` caps the heavy tests with the group `argon2-heavy`
//! (`.config/nextest.toml`, at most 2 at once). `cargo test` runs the tests of
//! one binary as threads of one process and has no group, so a slot file bounds
//! the derivations of this binary there: [`KDF_SLOTS`], no more. The slots are
//! advisory locks on files in the temporary directory, so they also bind
//! separate processes.
//!
//! Before PS-657 one file lock admitted a single derivation at a time, so the
//! group of 2 never filled. The production parameters are unchanged; only the
//! number of derivations at once went from 1 to 2. The same module exists in
//! `pigeon-sdk` (`src/kdf_slots.rs`, PS-650) and in `pigeon-store`: a test crate
//! cannot depend on a `cfg(test)` module of another crate. The unit tests in
//! `src/profile.rs` include this file with `#[path]`, so there is one copy here.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::Cell;
use std::fs::{File, OpenOptions};
use std::path::Path;
use std::thread;
use std::time::Duration;

/// How many derivations this binary may run at once: a per-binary memory bound
/// (256 MiB per derivation, ADR 0002 section 2.1). It must stay at most the
/// `max-threads` of the nextest group `argon2-heavy`, which is the cap across
/// crates (`.config/nextest.toml`); it need not equal it.
const KDF_SLOTS: usize = 2;

/// How long a test waits before it tries the slots again.
const RETRY_AFTER: Duration = Duration::from_millis(10);

/// A taken slot. The lock is released when the file is dropped.
pub struct KdfSlot {
    _file: File,
}

/// Clears the flag of this thread when its slot is given back, so a guard
/// dropped while a test panics does not leave the thread marked as holding one.
impl Drop for KdfSlot {
    fn drop(&mut self) {
        with_holds_slot(|holds| holds.set(false));
    }
}

/// Runs `access` on this thread's "holds a slot" flag.
fn with_holds_slot<T>(access: impl FnOnce(&Cell<bool>) -> T) -> T {
    thread_local! {
        static HOLDS_SLOT: Cell<bool> = const { Cell::new(false) };
    }
    HOLDS_SLOT.with(access)
}

/// Waits for a free slot and takes it. The name is also the marker that
/// `tools/dev/nextest-groups-check.py` looks for in a heavy test file, so a
/// test file that calls it must stay inside the group `argon2-heavy`.
///
/// Hold the guard around the key derivation only, not around the rest of the
/// test. Panics when this thread already holds a slot: a second wait on the
/// same thread would never end under contention.
#[allow(dead_code)]
pub fn exclusive_memory_lock() -> KdfSlot {
    take_slot()
}

/// Waits for a free slot and takes it; the shared wait behind the heavy-test
/// entry point above. Kept apart so the tests of this module can call it
/// without being counted as heavy tests.
pub fn take_slot() -> KdfSlot {
    with_holds_slot(|holds| {
        assert!(
            !holds.get(),
            "nested kdf slot take on one thread would deadlock under contention"
        );
        holds.set(true);
    });
    let files: Vec<File> = (0..KDF_SLOTS)
        .map(|index| slot_file_in(&std::env::temp_dir(), index))
        .collect();
    loop {
        for file in &files {
            if let Some(slot) = try_take(file) {
                return slot;
            }
        }
        thread::sleep(RETRY_AFTER);
    }
}

/// Takes the lock of `file` without waiting; `None` when another holder has it.
/// The guard keeps a duplicate of the handle: the lock lives on the open file
/// description, so it stays taken when the `File` opened here is dropped.
fn try_take(file: &File) -> Option<KdfSlot> {
    file.try_lock().ok()?;
    Some(KdfSlot {
        _file: file.try_clone().unwrap(),
    })
}

/// The slot file `index` of `dir`. A test passes a directory of its own so it
/// can hold both slots on one thread without waiting on the shared files.
fn slot_file_in(dir: &Path, index: usize) -> File {
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(format!("pigeon-cli-argon2-slot-{index}.lock")))
        .unwrap()
}

/// Takes a free slot among the files of `dir` without waiting and without the
/// thread flag: `None` when both are held.
#[allow(dead_code)]
pub fn try_take_in(dir: &Path) -> Option<KdfSlot> {
    (0..KDF_SLOTS)
        .map(|index| slot_file_in(dir, index))
        .find_map(|file| try_take(&file))
}
