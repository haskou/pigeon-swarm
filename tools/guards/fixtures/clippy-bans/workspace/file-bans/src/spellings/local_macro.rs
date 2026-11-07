// SPDX-License-Identifier: AGPL-3.0-only
//! Case 2 of SL-HOLD-PS868: a macro of the crate that expands to the call.

use std::path::Path;

macro_rules! planted {
    ($path:expr) => {
        std::fs::write($path, b"")
    };
}

pub fn plant(p: &Path) { let _ = planted!(p); }
