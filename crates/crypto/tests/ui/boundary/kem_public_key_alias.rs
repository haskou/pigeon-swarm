// SPDX-License-Identifier: AGPL-3.0-only
// The type alias `kem::PublicKey` (a clippy type row on `kem::Key` does not
// match the alias path) as an inferred conversion target.
fn alias(bytes: &[u8]) -> usize {
    let key: libsignal_protocol::kem::PublicKey = bytes.try_into().unwrap();
    key.serialize().len()
}

fn main() {
    let _ = alias(&[]);
}
