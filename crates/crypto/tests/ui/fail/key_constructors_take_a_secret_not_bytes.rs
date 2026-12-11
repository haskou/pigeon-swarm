// SPDX-License-Identifier: AGPL-3.0-only
// The curve private key and the wrap key of the key adapter take their bytes
// as a `Secret` block by value, never as a bare array or a slice, so no unwiped
// copy of the key bytes stays with the caller.
fn main() {
    let _ = pigeon_keys::curve::CurvePrivateKey::new([0_u8; 32]);
    let _ = pigeon_keys::aead::WrapKey::new([0_u8; 32]);
    let bytes = [0_u8; 32];
    let _ = pigeon_keys::curve::CurvePrivateKey::new(&bytes[..]);
}
