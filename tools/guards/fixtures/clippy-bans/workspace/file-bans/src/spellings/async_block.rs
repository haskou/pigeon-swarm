// SPDX-License-Identifier: AGPL-3.0-only
//! Case 2 of SL-HOLD-PS868: an `async` block.

use std::path::Path;

pub fn plant(p: &'static Path) {
    let _future = async move { std::fs::write(p, b"") };
}
