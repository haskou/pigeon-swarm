// SPDX-License-Identifier: AGPL-3.0-only
// PS-494 (ADR 0021 section 2.5): a grant leaves the type only by writing into a
// `SecretPayload`. The key field is out of reach of a caller and there is no
// bytes getter, no `AsRef<[u8]>` and no `Deref` to the record.
use pigeon_crypto::write_grant::WriteGrant;

fn main() {
    fn reach_in(grant: WriteGrant) {
        let _ = &grant.write_key;
    }
    fn as_bytes(grant: &WriteGrant) -> &[u8] {
        grant.as_bytes()
    }
    fn to_vec(grant: &WriteGrant) -> Vec<u8> {
        grant.to_bytes()
    }
    fn as_ref(grant: &WriteGrant) -> &[u8] {
        grant.as_ref()
    }
    let _ = (reach_in, as_bytes, to_vec, as_ref);
}
