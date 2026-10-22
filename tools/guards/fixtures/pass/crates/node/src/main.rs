// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate: randomness the security-random rule allows.

use rand::{TryRng as _, rngs::SysRng};

fn main() {
    let mut nonce = [0_u8; 32];
    let _ = SysRng.try_fill_bytes(&mut nonce);
    // pigeon-guards: allow(non-security-random): jitter for a log sample, not a secret
    let _sample: u8 = rand::random();
}

#[cfg(test)]
mod tests {
    #[test]
    fn draws() {
        let _: u64 = rand::random();
    }
}
