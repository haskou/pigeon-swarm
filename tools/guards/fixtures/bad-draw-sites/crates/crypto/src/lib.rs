// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate: `getrandom` through its manifest rename, and the
//! approved draw site `random.rs` next to a file that is not one.

mod other;
mod random;

pub fn direct(buffer: &mut [u8]) -> bool {
    getrandom03::fill(buffer).is_ok()
}

#[cfg(test)]
mod tests {
    fn sample(buffer: &mut [u8]) {
        let _ = rand09::rngs::OsRng;
        let _ = getrandom03::fill(buffer);
    }
}
