// SPDX-License-Identifier: AGPL-3.0-only
//! The twin of `a_dependent_cannot_name_the_root_key_through_the_crate` and of the
//! handle cases: a dependent names every item the crate offers for its work (the
//! handle, the lock, the error, the open intent), so the compile-fail cases fail
//! for the key and the forbidden shapes alone.

use pigeon_key_protection::{
    error::KeyProtectionError, handle::RootKeyHandle, held_lock::HeldLock, open::OpenIntent,
};

fn takes_the_handle_by_value(_handle: RootKeyHandle) {}

fn main() {
    let _ = takes_the_handle_by_value;
    let _ = HeldLock::take;
    let _ = OpenIntent::OpenExisting;
    let _: Option<KeyProtectionError> = None;
}
