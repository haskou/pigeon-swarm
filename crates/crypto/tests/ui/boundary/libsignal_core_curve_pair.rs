// SPDX-License-Identifier: AGPL-3.0-only
// The curve key pair at its `libsignal-core` path.
fn size() -> usize {
    size_of::<libsignal_core::curve::KeyPair>()
}

fn main() {
    let _ = size();
}
