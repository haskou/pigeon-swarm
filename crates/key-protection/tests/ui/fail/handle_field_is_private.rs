// SPDX-License-Identifier: AGPL-3.0-only
//! The key inside the handle is not reachable by a field access.

use pigeon_key_protection::handle::RootKeyHandle;

fn take(handle: &RootKeyHandle) {
    let _ = &handle.root_key;
}

fn main() {
    let _ = take;
}
