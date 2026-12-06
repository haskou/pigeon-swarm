// SPDX-License-Identifier: AGPL-3.0-only

use pigeon_crypto::{
    account::AccountId, identity::IdentityPublicKey, identity_records::AccountKeys, mothers,
    registration_id::RegistrationId,
};

use super::*;

fn own_account() -> Account {
    Account::from_seed_bytes(mothers::provisioning_a(), RegistrationId::new(7).unwrap()).unwrap()
}

fn claim(account_id: AccountId, identity_key: IdentityPublicKey) -> ClaimedSender {
    ClaimedSender {
        account_id,
        identity_key,
        device_id: own_account().device_id(),
    }
}

fn claim_of(keys: &AccountKeys) -> ClaimedSender {
    claim(*keys.account_id(), *keys.identity_public_key())
}

#[test]
fn a_blob_that_names_the_own_account_takes_the_own_branch() {
    let own = mothers::account_keys_a().unwrap();
    assert_eq!(route(&own_account(), &claim_of(&own)), Ok(Route::Own));
}

#[test]
fn a_blob_that_names_a_contact_takes_the_contact_branch() {
    let contact = mothers::account_keys_b().unwrap();
    assert_eq!(
        route(&own_account(), &claim_of(&contact)),
        Ok(Route::Contact)
    );
}

#[test]
fn the_own_identity_key_under_the_claim_of_another_account_is_refused() {
    let own = mothers::account_keys_a().unwrap();
    let other = mothers::account_keys_b().unwrap();
    let foreign = claim(*other.account_id(), *own.identity_public_key());
    assert_eq!(
        route(&own_account(), &foreign),
        Err(RouteError::OwnKeyForeignClaim)
    );
}

#[test]
fn the_account_id_alone_decides_the_own_branch() {
    // The twin of the refusal above: the same own id under another identity key is the own
    // account's branch, because the id commits to both keys and the key alone never decides.
    let own = mothers::account_keys_a().unwrap();
    let other = mothers::account_keys_b().unwrap();
    let claimed = claim(*own.account_id(), *other.identity_public_key());
    assert_eq!(route(&own_account(), &claimed), Ok(Route::Own));
}

#[test]
fn an_unknown_holder_is_told_to_learn_only_when_a_fetch_could_change_the_answer() {
    assert_eq!(unkept_holder(true), OwnRefusal::HolderNotKept);
    assert_eq!(unkept_holder(false), OwnRefusal::NoActiveHolder);
}

#[test]
fn a_binding_that_does_not_verify_is_an_unkept_holder_only_when_a_fetch_could_learn() {
    let invalid = CoreError::Binding(BindingError::Invalid);
    assert_eq!(failed_bind(&invalid, true), Some(OwnRefusal::HolderNotKept));
    assert_eq!(failed_bind(&invalid, false), None);
}

#[test]
fn every_other_failed_bind_is_returned_as_it_is() {
    for error in [
        CoreError::Binding(BindingError::DeviceMismatch),
        CoreError::Binding(BindingError::NotSessionStarting),
        CoreError::Binding(BindingError::StaleStart),
        CoreError::NoSession,
        CoreError::SenderMismatch,
    ] {
        assert_eq!(failed_bind(&error, true), None, "{error:?}");
        assert_eq!(failed_bind(&error, false), None, "{error:?}");
    }
}
