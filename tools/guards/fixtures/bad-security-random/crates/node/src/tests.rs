// SPDX-License-Identifier: AGPL-3.0-only
//! Reached only through `#[cfg(test)] mod tests;`, which is no test location: scanned like product code.

fn sample() -> u64 {
    rand::random()
}
