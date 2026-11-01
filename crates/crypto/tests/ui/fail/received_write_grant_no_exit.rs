// SPDX-License-Identifier: AGPL-3.0-only
// PS-864 (ADR 0021 section 2.5): a received grant leaves the type only by writing into
// a `SecretPayload`. The key field is out of reach and there is no bytes getter, no
// `AsRef<[u8]>` and no `Deref` to the record.
use pigeon_crypto::write_grant::ReceivedWriteGrant;

fn main() {
    fn reach_in(grant: ReceivedWriteGrant) {
        let _ = &grant.write_key;
    }
    fn as_bytes(grant: &ReceivedWriteGrant) -> &[u8] {
        grant.as_bytes()
    }
    fn to_vec(grant: &ReceivedWriteGrant) -> Vec<u8> {
        grant.to_bytes()
    }
    fn as_ref(grant: &ReceivedWriteGrant) -> &[u8] {
        grant.as_ref()
    }
    let _ = (reach_in, as_bytes, to_vec, as_ref);
}
