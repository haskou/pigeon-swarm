// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate: randomness the security-random rule allows.

mod nonce_source;

fn main() {
    let mut nonce = [0_u8; 32];
    let _ = nonce_source::fill(&mut nonce);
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
