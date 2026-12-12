// SPDX-License-Identifier: AGPL-3.0-only
// The type alias `kem::SecretKey` behind a module import, as an inferred
// conversion target.
use libsignal_protocol::kem;

fn alias(bytes: &[u8]) -> usize {
    let secret: kem::SecretKey = bytes.try_into().unwrap();
    std::mem::size_of_val(&secret)
}

fn main() {
    let _ = alias(&[]);
}
