// SPDX-License-Identifier: AGPL-3.0-only
// AES-256-GCM of the adapter takes a purpose key type, never raw key bytes.
fn raw() {
    let mut buffer = [0_u8; 4];
    let _ = pigeon_keys::aead::seal_object(&[0_u8; 32], &[0_u8; 12], b"", &mut buffer);
}

fn main() {
    raw();
}
