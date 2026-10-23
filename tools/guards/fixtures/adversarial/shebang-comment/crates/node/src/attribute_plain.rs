#![cfg(test)]
// SPDX-License-Identifier: AGPL-3.0-only
//! Must-pass: a real inner attribute makes the file test-only.

fn hidden() -> u64 {
    rand::random()
}
