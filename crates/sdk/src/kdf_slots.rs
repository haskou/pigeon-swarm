// SPDX-License-Identifier: AGPL-3.0-only
//! Test-only: how many real Argon2id derivations the unit tests of this crate
//! run at the same time.
//!
//! Each derivation allocates a matrix of 256 MiB or more (ADR 0002 section
//! 2.1). `cargo nextest` caps the heavy tests with the group `argon2-heavy`
//! (`.config/nextest.toml`, at most 2 at once). `cargo test` runs the tests of
//! one binary as threads of one process and has no group, so a slot file
//! keeps the same bound there: [`KDF_SLOTS`] guards, no more. The slots are
//! advisory locks on files in the temporary directory, so they also bind
//! separate processes.
//!
//! Before PS-650 one file lock was held for whole tests: every test that opened
//! a profile ran alone, the group of 2 never filled, and the signing and
//! database work of each test was serialized with its key derivation.

use std::{
    cell::Cell,
    fs::{File, OpenOptions},
    path::Path,
    thread,
    time::Duration,
};

/// How many derivations may run at once; the `max-threads` of the nextest
/// group `argon2-heavy`.
const KDF_SLOTS: usize = 2;

/// How long a test waits before it tries the slots again.
const RETRY_AFTER: Duration = Duration::from_millis(10);

/// A taken slot. The lock is released when the file is dropped.
pub(crate) struct KdfSlot {
    _file: File,
}

/// Clears the flag of this thread when its slot is given back. A guard dropped
/// while a test panics must not leave the thread marked as holding a slot, or
/// the next take on that thread would panic for no reason.
impl Drop for KdfSlot {
    fn drop(&mut self) {
        with_holds_slot(|holds| holds.set(false));
    }
}

/// Runs `access` on this thread's "holds a slot" flag. The `thread_local!` sits
/// inside the function so it is not a macro in item position, which the public
/// inventory (`tests/public_inventory.rs`) refuses because it cannot see what
/// such a macro defines.
fn with_holds_slot<T>(access: impl FnOnce(&Cell<bool>) -> T) -> T {
    thread_local! {
        static HOLDS_SLOT: Cell<bool> = const { Cell::new(false) };
    }
    HOLDS_SLOT.with(access)
}

/// Waits for a free slot and takes it. The name is also the marker that
/// `tools/dev/nextest-groups-check.py` looks for in a heavy test module, so a
/// test module that calls it must stay inside the group `argon2-heavy`.
///
/// Panics when this thread already holds a slot (see `take_slot`): a second
/// wait on the same thread would never end under contention.
pub(crate) fn exclusive_memory_lock() -> KdfSlot {
    take_slot()
}

fn take_slot() -> KdfSlot {
    // A slot is a lock on a process-wide file, so a second take on this thread
    // cannot succeed while its own guard lives: under contention the thread
    // would wait for a lock that only its own call stack can release. Panic
    // with this message instead of hanging.
    with_holds_slot(|holds| {
        assert!(
            !holds.get(),
            "nested kdf slot take on one thread would deadlock under contention"
        );
        holds.set(true);
    });
    let files: Vec<File> = (0..KDF_SLOTS).map(slot_file).collect();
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
        _file: file.try_clone().expect("duplicate a slot file handle"),
    })
}

fn slot_file(index: usize) -> File {
    slot_file_in(&std::env::temp_dir(), index)
}

/// The slot file `index` of `dir`. A test passes a directory of its own so it
/// can hold both slots on one thread and neither takes nor waits on the shared
/// files of the other tests.
fn slot_file_in(dir: &Path, index: usize) -> File {
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(format!("pigeon-sdk-argon2-slot-{index}.lock")))
        .expect("open a slot file in the temporary directory")
}

/// Takes a free slot among the files of `dir` without waiting and without the
/// thread flag: `None` when both are held. The flag is left alone because the
/// tests of this module need both slots in one thread, which `take_slot`
/// forbids by design.
#[cfg(test)]
fn try_take_in(dir: &Path) -> Option<KdfSlot> {
    (0..KDF_SLOTS)
        .map(|index| slot_file_in(dir, index))
        .find_map(|file| try_take(&file))
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf, process};

    use super::*;

    /// A directory of its own for one test: the process id keeps separate test
    /// binaries apart, the test name the tests of this binary.
    fn test_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("pigeon-sdk-kdf-slots-{}-{name}", process::id()));
        fs::create_dir_all(&dir).expect("create the test slot directory");
        dir
    }

    #[test]
    fn a_slot_is_free_again_after_its_guard_drops() {
        let first = take_slot();
        drop(first);
        let _second = take_slot();
    }

    /// Both slots held: a third take gets nothing, and the slot of a dropped
    /// guard is free again. Its own directory keeps the test away from the
    /// shared files the other tests wait on.
    #[test]
    fn a_third_take_gets_the_slot_of_a_dropped_guard() {
        let dir = test_dir("a_third_take_gets_the_slot_of_a_dropped_guard");
        let first = try_take_in(&dir).expect("take the first slot");
        let second = try_take_in(&dir).expect("take the second slot");
        assert!(try_take_in(&dir).is_none(), "both slots are held");
        drop(first);
        assert!(
            try_take_in(&dir).is_some(),
            "the slot of the dropped guard is free"
        );
        drop(second);
        fs::remove_dir_all(&dir).expect("remove the test slot directory");
    }

    /// A second take on the same thread would wait for a lock that only its own
    /// guard can release, so it panics instead of hanging.
    #[test]
    #[should_panic(expected = "nested kdf slot take")]
    fn a_nested_take_on_one_thread_panics() {
        let _first = take_slot();
        let _second = take_slot();
    }
}
