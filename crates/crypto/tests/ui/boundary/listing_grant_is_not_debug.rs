// SPDX-License-Identifier: AGPL-3.0-only
// A grant prints nothing: no `Debug` (twin:
// `listing_grant_twins::a_typed_seed_gives_a_grant`).
use pigeon_crypto::identity_records::listing_grant::ListingGrant;

fn shown(grant: &ListingGrant) -> String {
    format!("{grant:?}")
}

fn main() {
    let _ = shown;
}
