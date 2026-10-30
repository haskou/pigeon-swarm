// SPDX-License-Identifier: AGPL-3.0-only
/// Planted uses of the `rand_core` 0.6.4 and `getrandom` 0.2.17 entries.
pub fn planted() -> u32 {
    let mut bytes = [0_u8; 1];
    let _ = getrandom::getrandom(&mut bytes);
    rand_core::RngCore::next_u32(&mut rand_core::OsRng)
}
