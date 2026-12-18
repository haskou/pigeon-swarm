// SPDX-License-Identifier: AGPL-3.0-only
//! The twin of `a_dependent_cannot_implement_the_file_lock`: a dependent names
//! the trait, holds the one lock the crate makes and passes it on by the trait,
//! so the compile-fail case fails for the impl alone.

use pigeon_key_protection::held_lock::{FileLock, HeldLock};

fn takes_a_lock(_lock: &mut dyn FileLock) {}

fn is_a_file_lock<T: FileLock>() {}

fn main() {
    let _ = takes_a_lock;
    is_a_file_lock::<HeldLock>();
}
