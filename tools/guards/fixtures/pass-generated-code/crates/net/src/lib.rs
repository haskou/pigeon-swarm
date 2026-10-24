// SPDX-License-Identifier: AGPL-3.0-only
//! Data from OUT_DIR is not code.
pub const TABLE: &str = include_str!(concat!(env!("OUT_DIR"), "/table.txt"));
pub const BLOB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/blob.bin"));

#[cfg(test)]
mod tests {
    include!(concat!(env!("OUT_DIR"), "/test_only.rs"));
}

#[cfg(test)]
mod more_tests;
