// SPDX-License-Identifier: AGPL-3.0-only
//! A `Debug` print of the handle would be a print of the key.

use pigeon_key_protection::handle::RootKeyHandle;

fn print(handle: &RootKeyHandle) -> String {
    format!("{handle:?}")
}

fn main() {
    let _ = print;
}
