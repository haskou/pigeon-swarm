// SPDX-License-Identifier: AGPL-3.0-only
//! The crate re-exports no item of a lower crate: the key type is not reachable
//! by a path of `pigeon_key_protection`.

use pigeon_key_protection::handle::RootKey;

fn main() {
    let _ = std::mem::size_of::<RootKey>();
}
