// SPDX-License-Identifier: AGPL-3.0-only
//! A `use` rename of the type (case 11).

use std::time::Instant as Wall;

pub fn plant() {
    let _ = Wall::now();
}
