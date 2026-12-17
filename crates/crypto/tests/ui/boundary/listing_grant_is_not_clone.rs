// SPDX-License-Identifier: AGPL-3.0-only
// One act of the person gives one grant: it cannot be copied (twin:
// `listing_grant_twins::a_typed_seed_gives_a_grant`).
use pigeon_crypto::identity_records::listing_grant::{ListingGrant, TypedSeedAct};

fn copy(grant: ListingGrant<TypedSeedAct>) -> ListingGrant<TypedSeedAct> {
    grant.clone()
}

fn main() {
    let _ = copy;
}
