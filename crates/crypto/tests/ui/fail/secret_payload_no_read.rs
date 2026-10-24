// SPDX-License-Identifier: AGPL-3.0-only
// PS-494 (ADR 0021 section 2.5): a `SecretPayload` can be written and encrypted,
// never read. The buffer is out of reach of a caller and there is no bytes
// getter, no `AsRef<[u8]>` and no `Deref` to a slice.
use pigeon_crypto::secret_payload::SecretPayload;

fn main() {
    fn reach_in(payload: SecretPayload) {
        let _ = &payload.bytes;
    }
    fn as_bytes(payload: &SecretPayload) -> &[u8] {
        payload.as_bytes()
    }
    fn as_slice(payload: &SecretPayload) -> &[u8] {
        payload.as_slice()
    }
    fn deref(payload: &SecretPayload) -> &[u8] {
        &**payload
    }
    fn as_ref(payload: &SecretPayload) -> &[u8] {
        payload.as_ref()
    }
    fn into_vec(payload: SecretPayload) -> Vec<u8> {
        payload.into_vec()
    }
    let _ = (reach_in, as_bytes, as_slice, deref, as_ref, into_vec);
}
