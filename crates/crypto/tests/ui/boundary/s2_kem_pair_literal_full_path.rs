// SPDX-License-Identifier: AGPL-3.0-only
// A KEM key pair built by a struct literal at its full path.
fn s2(a: &[u8], b: &[u8]) -> Option<usize> {
    let p = libsignal_protocol::kem::KeyPair {
        public_key: a.try_into().ok()?,
        secret_key: b.try_into().ok()?,
    };
    Some(core::mem::size_of_val(&p))
}

fn main() {
    let _ = s2(&[], &[]);
}
