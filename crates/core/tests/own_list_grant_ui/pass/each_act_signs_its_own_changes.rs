// SPDX-License-Identifier: AGPL-3.0-only
//! The permitted shapes: a unit of a password grant beside a change of a password grant, a unit of
//! a typed seed grant beside a change of a typed seed grant, and the planned change turned into
//! the change of one act. The control of the `own_list_grant_ui` failures.
use pigeon_core::own_list::{
    ChangeOfAnotherAct, GrantedChange, OwnListChange, PasswordListChange, TypedSeedListChange,
};
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::listing_grant::{ListingUnit, PasswordAct, TypedSeedAct};

fn a_password_unit_signs_a_linking(
    key: DeviceAuthPublicKey,
    unit: ListingUnit<PasswordAct>,
) -> GrantedChange {
    GrantedChange::Password(PasswordListChange::ListLinked(key), unit)
}

fn a_typed_seed_unit_signs_a_recovery(
    key: DeviceAuthPublicKey,
    unit: ListingUnit<TypedSeedAct>,
) -> GrantedChange {
    GrantedChange::TypedSeed(TypedSeedListChange::ListRecovering(key), unit)
}

fn a_planned_change_is_turned_into_the_change_of_an_act(
    planned: OwnListChange,
) -> Result<(PasswordListChange, TypedSeedListChange), ChangeOfAnotherAct> {
    Ok((planned.try_into()?, planned.try_into()?))
}

fn main() {
    let _ = (
        a_password_unit_signs_a_linking,
        a_typed_seed_unit_signs_a_recovery,
        a_planned_change_is_turned_into_the_change_of_an_act,
    );
}
