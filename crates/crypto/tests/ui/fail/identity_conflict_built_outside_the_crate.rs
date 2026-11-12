// SPDX-License-Identifier: AGPL-3.0-only
// The fields of a proof are private: a proof comes only from
// `IdentityConflict::prove`, never from a struct expression (ADR 0012 section 2.8).
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_crypto::identity_records::identity_conflict::IdentityConflict;

fn main() {
    fn literal(account_id: AccountId, version: u64, conflicting_pq: IdentityPqPublicKey) -> IdentityConflict {
        IdentityConflict {
            account_id,
            version,
            conflicting_pq,
        }
    }
    let _ = literal;
}
