// SPDX-License-Identifier: AGPL-3.0-only
//! A glob of a module outside the adapter brings an outside macro under the name `local`, which a sibling
//! file defines as its own: the name is the adapter's in the sibling, the outside macro's here.

use crate::cases::macros::*;

pub fn call() -> u8 {
    local!() //~ KEY
}
