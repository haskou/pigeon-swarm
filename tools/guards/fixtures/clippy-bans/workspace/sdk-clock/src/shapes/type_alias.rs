// SPDX-License-Identifier: AGPL-3.0-only
//! A type alias (case 14).

type Wall = std::time::Instant;

pub fn plant() {
    let _ = Wall::now();
}
