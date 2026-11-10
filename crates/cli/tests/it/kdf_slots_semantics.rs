// SPDX-License-Identifier: AGPL-3.0-only
//! The slot module the tests of this crate share (PS-657): two
//! slots, a slot is free again once its guard drops, and a nested take on one
//! thread panics instead of hanging. No derivation runs here, so this binary is
//! not in the `argon2-heavy` group.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::kdf_slots;

use crate::test_files;

use std::process;

use kdf_slots::{take_slot, try_take_in};

/// A directory of its own for one test: the process id keeps separate test
/// binaries apart, the test name the tests of this binary.
fn test_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pigeon-cli-kdf-slots-{}-{name}", process::id()));
    test_files::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn two_slots_can_be_held_at_once_and_a_third_take_gets_nothing() {
    let dir = test_dir("two_slots_can_be_held_at_once");
    let first = try_take_in(&dir);
    let second = try_take_in(&dir);

    assert!(first.is_some() && second.is_some(), "two slots are free");
    assert!(try_take_in(&dir).is_none(), "both slots are held");
    test_files::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_slot_of_a_dropped_guard_is_free_again() {
    let dir = test_dir("the_slot_of_a_dropped_guard_is_free_again");
    let first = try_take_in(&dir).unwrap();
    let _second = try_take_in(&dir).unwrap();

    drop(first);

    assert!(try_take_in(&dir).is_some());
    test_files::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_slot_taken_through_the_shared_files_is_free_after_its_guard_drops() {
    drop(take_slot());
    let _again = take_slot();
}

/// A second take on the same thread would wait for a lock that only its own
/// guard can release, so it panics instead of hanging.
#[test]
#[should_panic(expected = "nested kdf slot take")]
fn a_nested_take_on_one_thread_panics() {
    let _first = take_slot();
    let _second = take_slot();
}
