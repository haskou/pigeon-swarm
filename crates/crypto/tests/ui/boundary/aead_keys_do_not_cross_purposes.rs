// SPDX-License-Identifier: AGPL-3.0-only
// The history object key does not open or seal a local-protection wrap, and the
// wrap key does not seal a history object.
fn crossed(object: &pigeon_keys::aead::ObjectKey, wrap: &pigeon_keys::aead::WrapKey) {
    let mut buffer = [0_u8; 4];
    let _ = pigeon_keys::aead::seal_wrap(object, &[0_u8; 12], b"", &mut buffer);
    let _ = pigeon_keys::aead::seal_object(wrap, &[0_u8; 12], b"", &mut buffer);
}

fn main() {
    let _ = crossed;
}
