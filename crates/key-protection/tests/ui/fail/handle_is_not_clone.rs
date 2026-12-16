// SPDX-License-Identifier: AGPL-3.0-only
//! A copy of the handle would be a second owner of the key.

use pigeon_key_protection::handle::RootKeyHandle;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<RootKeyHandle>();
}
