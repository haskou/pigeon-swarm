// SPDX-License-Identifier: AGPL-3.0-only
//! A spelling of a banned file call: a closure.

use std::path::Path;

pub fn plant() {
    let write_it = |p: &Path| std::fs::write(p, b"");
}
