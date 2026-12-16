// SPDX-License-Identifier: AGPL-3.0-only
// Negative control of the `listing_*` and `own_device_list_*` boundary cases
// (ADR 0028 section 2.2 rule 2): each function below is the accepted shape next
// to a refused one, with the same imports, so a case fails for the shape its
// name states and not for an unresolved name.
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_crypto::identity_records::device_list::observation::intended::ListIntent;
use pigeon_crypto::identity_records::listing_grant::{
    ListingGrant, TypedSeedGrantError, ListingUnit,
};
use pigeon_crypto::seed::Seed;

fn a_typed_seed_gives_a_grant(text: &str) -> Result<(Seed, ListingGrant), TypedSeedGrantError> {
    ListingGrant::of_typed_seed(text)
}

fn a_grant_gives_a_unit_that_signs_once(
    signer: &RecordSigner<'_>,
    grant: &mut ListingGrant,
    devices: &DeviceSet,
) -> Result<Vec<u8>, RecordError> {
    let unit: ListingUnit = grant.take().ok_or(RecordError::Internal)?;
    signer
        .own_device_list(unit, 2, devices, &ListIntent::default(), &[])
        .map(|intended| intended.bytes().to_vec())
}

fn main() {
    let _ = (
        a_typed_seed_gives_a_grant,
        a_grant_gives_a_unit_that_signs_once,
    );
}
