// SPDX-License-Identifier: AGPL-3.0-only
// A curve key pair built by a struct literal at its full path, its fields
// filled by inferred conversions: no `use` line and no spelled field type.
fn s1(a: &[u8], b: &[u8], c: &[u8]) -> Option<bool> {
    let x = libsignal_protocol::KeyPair {
        public_key: a.try_into().ok()?,
        private_key: c.try_into().ok()?,
    };
    let y = libsignal_protocol::KeyPair {
        public_key: b.try_into().ok()?,
        private_key: c.try_into().ok()?,
    };
    Some(x.public_key == y.public_key)
}

fn main() {
    let _ = s1(&[], &[], &[]);
}
