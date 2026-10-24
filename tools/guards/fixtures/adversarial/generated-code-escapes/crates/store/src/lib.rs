// SPDX-License-Identifier: AGPL-3.0-only
//! Clean.
pub const A: &str = include_str!(concat!(env!("OUT_DIR"), "/a.txt"));
pub const B: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/b.bin"));
#[cfg(test)]
mod tests {
    include!(concat!(env!("OUT_DIR"), "/t.rs"));
}
