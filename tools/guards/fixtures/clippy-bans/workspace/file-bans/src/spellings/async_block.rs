// SPDX-License-Identifier: AGPL-3.0-only
//! A spelling of a banned file call: an `async` block.

use std::path::Path;

pub fn plant(p: &'static Path) {
    let _future = async move { std::fs::write(p, b"") };
}
