// SPDX-License-Identifier: AGPL-3.0-only
// A curve key pair built by a literal and taken apart by a pattern.
fn s3(a: &[u8], c: &[u8]) -> Option<bool> {
    let libsignal_protocol::KeyPair {
        public_key,
        private_key,
    } = libsignal_protocol::KeyPair {
        public_key: a.try_into().ok()?,
        private_key: c.try_into().ok()?,
    };
    Some(public_key == public_key.clone() && core::mem::size_of_val(&private_key) > 0)
}

fn main() {
    let _ = s3(&[], &[]);
}
