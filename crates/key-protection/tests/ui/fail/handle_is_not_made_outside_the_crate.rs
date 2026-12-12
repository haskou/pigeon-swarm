// SPDX-License-Identifier: AGPL-3.0-only
//! Only the unlock, the creation and the draft of the crate make a handle: there
//! is no public constructor.

use pigeon_key_protection::handle::RootKeyHandle;

fn main() {
    let _ = RootKeyHandle::new;
}
