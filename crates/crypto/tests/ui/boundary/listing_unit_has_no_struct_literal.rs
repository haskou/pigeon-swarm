// SPDX-License-Identifier: AGPL-3.0-only
// The unit has a private field: a struct expression cannot name an account
// of the caller's choice (twin:
// `listing_grant_twins::a_grant_gives_a_unit_that_signs_once`).
use std::marker::PhantomData;

use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_records::listing_grant::{ListingUnit, TypedSeedAct};

fn by_literal(identity: IdentityPublicKey) -> ListingUnit<TypedSeedAct> {
    ListingUnit {
        identity,
        act: PhantomData,
    }
}

fn main() {
    let _ = by_literal;
}
