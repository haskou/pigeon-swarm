// SPDX-License-Identifier: AGPL-3.0-only
//! A glob of another crate: its exported macros are in scope by name.

use pigeon_macros::*;

pub fn call() -> u8 {
    smuggle!() //~ KEY
}
