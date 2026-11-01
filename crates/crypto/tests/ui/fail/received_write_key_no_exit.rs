// SPDX-License-Identifier: AGPL-3.0-only
// PS-864 (ADR 0021 section 2.5): the private bytes of a `ReceivedWriteKey` leave the type
// only through the export of a received grant and sealed as a `WrappedReceivedWriteKey`.
// The crate-private accessors and constructor and the field are out of reach; there is no
// bytes getter and no constructor from raw bytes.
use pigeon_crypto::received_write_key::ReceivedWriteKey;

fn main() {
    fn reach_in(key: ReceivedWriteKey) {
        let _ = key.scalar();
        let _ = key.duplicate();
        let _ = &key.0;
        let _ = ReceivedWriteKey::from_grant_bytes(&[7; 32]);
    }
    fn as_bytes(key: &ReceivedWriteKey) -> &[u8] {
        key.as_bytes()
    }
    fn to_vec(key: &ReceivedWriteKey) -> Vec<u8> {
        key.to_bytes()
    }
    fn as_ref(key: &ReceivedWriteKey) -> &[u8] {
        key.as_ref()
    }
    let _ = (reach_in, as_bytes, to_vec, as_ref);
}
