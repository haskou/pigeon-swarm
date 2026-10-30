// SPDX-License-Identifier: AGPL-3.0-only
//! A `super::` chain that leaves the adapter and globs the crate root, where an outside macro is re-exported.

use super::super::*;

pub fn call() -> u8 {
    climbed!() //~ KEY
}
