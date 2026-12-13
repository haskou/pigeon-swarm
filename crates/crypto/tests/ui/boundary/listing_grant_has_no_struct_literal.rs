// SPDX-License-Identifier: AGPL-3.0-only
// The grant has private fields: a struct expression cannot name an account
// and a count of the caller's choice (twin:
// `listing_grant_twins::a_typed_seed_gives_a_grant`).
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_records::listing_grant::ListingGrant;

fn by_literal(identity: IdentityPublicKey) -> ListingGrant {
    ListingGrant {
        identity,
        remaining: 3,
    }
}

fn main() {
    let _ = by_literal;
}
