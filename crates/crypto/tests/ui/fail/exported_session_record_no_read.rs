// SPDX-License-Identifier: AGPL-3.0-only
// PS-483 (ADR 0011 section 2.6, R2): an `ExportedSessionRecord` is opaque. Its
// bytes reach only the store port, in the commit; the buffer is out of reach of a
// caller and there is no bytes getter, no `AsRef<[u8]>` and no `Deref` to a slice.
use pigeon_crypto::session::record::ExportedSessionRecord;

fn main() {
    fn reach_in(payload: ExportedSessionRecord) {
        let _ = &payload.bytes;
    }
    fn as_bytes(payload: &ExportedSessionRecord) -> &[u8] {
        payload.as_bytes()
    }
    fn as_slice(payload: &ExportedSessionRecord) -> &[u8] {
        payload.as_slice()
    }
    fn deref(payload: &ExportedSessionRecord) -> &[u8] {
        &**payload
    }
    fn as_ref(payload: &ExportedSessionRecord) -> &[u8] {
        payload.as_ref()
    }
    fn into_vec(payload: ExportedSessionRecord) -> Vec<u8> {
        payload.into_vec()
    }
    let _ = (reach_in, as_bytes, as_slice, deref, as_ref, into_vec);
}
