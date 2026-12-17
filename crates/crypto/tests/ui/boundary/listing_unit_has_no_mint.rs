// SPDX-License-Identifier: AGPL-3.0-only
// A unit is taken from a grant and made nowhere else (twin:
// `listing_grant_twins::a_grant_gives_a_unit_that_signs_once`).
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_records::listing_grant::{ListingUnit, TypedSeedAct};

fn second_mint(identity: IdentityPublicKey) -> ListingUnit<TypedSeedAct> {
    ListingUnit::mint(identity)
}

fn main() {
    let _ = second_mint;
}
