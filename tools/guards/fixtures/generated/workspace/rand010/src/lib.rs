// SPDX-License-Identifier: AGPL-3.0-only
/// Planted uses of the `rand` 0.10.3 and `getrandom` 0.4.3 entries.
pub fn planted() -> u32 {
    let mut bytes = [0_u8; 1];
    let _ = getrandom::fill(&mut bytes);
    rand::random::<u32>()
}
