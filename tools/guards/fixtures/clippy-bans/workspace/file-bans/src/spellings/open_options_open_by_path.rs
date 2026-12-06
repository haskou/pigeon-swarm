// SPDX-License-Identifier: AGPL-3.0-only
//! A spelling of a banned file call: `OpenOptions::open(&options, path)`.

use std::fs::OpenOptions;
use std::path::Path;

pub fn plant(p: &Path) {
    let options = OpenOptions::new();
    let _ = OpenOptions::open(&options, p);
}
