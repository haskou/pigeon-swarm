// SPDX-License-Identifier: AGPL-3.0-only
// One unit signs one list: it cannot be copied (twin:
// `listing_grant_twins::a_grant_gives_a_unit_that_signs_once`).
use pigeon_crypto::identity_records::listing_grant::{ListingUnit, TypedSeedAct};

fn copy(unit: ListingUnit<TypedSeedAct>) -> ListingUnit<TypedSeedAct> {
    unit.clone()
}

fn main() {
    let _ = copy;
}
