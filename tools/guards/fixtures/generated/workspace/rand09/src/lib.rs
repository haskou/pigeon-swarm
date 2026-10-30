// SPDX-License-Identifier: AGPL-3.0-only
/// Planted uses of the `rand` 0.9.5 and `getrandom` 0.3.4 entries.
pub fn planted() -> u32 {
    let mut bytes = [0_u8; 1];
    let _ = getrandom::fill(&mut bytes);
    let mut generator = rand::rng();
    rand::Rng::random::<u32>(&mut generator)
}
