// SPDX-License-Identifier: AGPL-3.0-only
//! A `Profile` is `Send` but not `Sync`, so `Messenger` and `Receiver`, which borrow it, are not
//! `Send`: that premise is why the owned handle builds the profile on a thread of its own (E0277).
fn assert_sync<T: Sync>() {}

fn main() {
    assert_sync::<pigeon_sdk::Profile>();
}
