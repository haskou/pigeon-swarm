// SPDX-License-Identifier: AGPL-3.0-only
// Negative control of the `listing_*`, `own_device_list_*` and `kept_list_*`
// boundary cases (ADR 0028 section 2.2 rule 2, ADR 0027 section 2.3): each
// function below is the accepted shape next to a refused one, with the same
// imports, so a case fails for the shape its name states and not for an
// unresolved name.
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_crypto::identity_records::device_list::observation::anchor::OwnDeviceAnchor;
use pigeon_crypto::identity_records::device_list::observation::error::ObservationError;
use pigeon_crypto::identity_records::device_list::observation::intended::{
    IntendedDeviceList, KeptDeviceList, ListIntent,
};
use pigeon_crypto::identity_records::device_list::observation::observed_set::ObservedSet;
use pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition;
use pigeon_crypto::identity_records::listing_grant::{
    ListingGrant, ListingUnit, TypedSeedAct, TypedSeedGrantError,
};
use pigeon_crypto::seed::Seed;

fn a_typed_seed_gives_a_grant(
    text: &str,
) -> Result<(Seed, ListingGrant<TypedSeedAct>), TypedSeedGrantError> {
    ListingGrant::of_typed_seed(text)
}

fn a_grant_gives_a_unit_that_signs_once(
    signer: &RecordSigner<'_>,
    grant: &mut ListingGrant<TypedSeedAct>,
    devices: &DeviceSet,
) -> Result<IntendedDeviceList, RecordError> {
    let unit: ListingUnit<TypedSeedAct> = grant.take().ok_or(RecordError::Internal)?;
    signer.own_device_list(unit, 2, devices, &ListIntent::default(), &[])
}

fn a_kept_list_is_sent(kept: KeptDeviceList) -> Vec<u8> {
    kept.into_bytes()
}

fn a_list_kept_with_no_exemption_is_sent(signed: IntendedDeviceList) -> Vec<u8> {
    signed.without_exemption().into_bytes()
}

fn a_kept_list_is_copied_to_store(signed: IntendedDeviceList) -> (Vec<u8>, KeptDeviceList) {
    let kept = signed.without_exemption();
    (kept.bytes().to_vec(), kept)
}

fn a_kept_list_is_observed_once(
    signed: IntendedDeviceList,
    observed: &ObservedSet,
    anchor: &OwnDeviceAnchor,
) -> Result<Vec<u8>, ObservationError> {
    let (_transition, kept) = ObservedTransition::observe_kept(signed, observed, anchor)?;
    Ok(kept.into_bytes())
}

fn main() {
    let _ = (
        a_typed_seed_gives_a_grant,
        a_grant_gives_a_unit_that_signs_once,
        a_kept_list_is_sent,
        a_list_kept_with_no_exemption_is_sent,
        a_kept_list_is_copied_to_store,
        a_kept_list_is_observed_once,
    );
}
