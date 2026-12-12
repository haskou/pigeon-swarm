// SPDX-License-Identifier: AGPL-3.0-only
//! A `Serialize` of the handle would write the key out.

use pigeon_key_protection::handle::RootKeyHandle;
use serde::Serialize;

fn needs_serialize<T: Serialize>() {}

fn main() {
    needs_serialize::<RootKeyHandle>();
}
