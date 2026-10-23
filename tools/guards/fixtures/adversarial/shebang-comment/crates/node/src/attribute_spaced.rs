#! [cfg(test)]
// SPDX-License-Identifier: AGPL-3.0-only
//! Must-pass: whitespace between `#!` and `[` is still an inner attribute.

fn hidden() -> u64 {
    rand::random()
}
