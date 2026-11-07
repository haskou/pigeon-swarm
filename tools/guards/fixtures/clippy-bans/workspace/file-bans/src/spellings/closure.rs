// SPDX-License-Identifier: AGPL-3.0-only
//! Case 2 of SL-HOLD-PS868: a closure.

use std::path::Path;

pub fn plant() {
    let write_it = |p: &Path| std::fs::write(p, b"");
}
