// SPDX-License-Identifier: AGPL-3.0-only
//! A unit of a password grant is paired only with a change of a password grant: the listing of a
//! recovery, a change of the typed seed, does not compile beside it. The control:
//! `pass/each_act_signs_its_own_changes.rs`.
use pigeon_core::own_list::{GrantedChange, TypedSeedListChange};
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::listing_grant::{ListingUnit, PasswordAct};

fn probe(key: DeviceAuthPublicKey, unit: ListingUnit<PasswordAct>) -> GrantedChange {
    GrantedChange::Password(TypedSeedListChange::ListRecovering(key), unit)
}

fn main() {
    let _ = probe;
}
