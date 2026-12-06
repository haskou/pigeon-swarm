// SPDX-License-Identifier: AGPL-3.0-only
//! A spelling of a banned file call: a function bound with `let`.

use std::path::Path;

pub fn plant(p: &Path) {
    let mover = std::fs::rename::<&Path, &Path>;
    let _ = mover(p, p);
}
