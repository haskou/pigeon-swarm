// SPDX-License-Identifier: AGPL-3.0-only
//! The device key of a profile signs nothing for another account or another
//! device: a method that takes an account, account keys, a bundle or a seed
//! refuses one that is not the profile's own. One test for each compared
//! value; the other values of each are the profile's own, so no other check
//! answers.

use pigeon_core::{
    account::{Account, seed_account_keys},
    error::CoreError,
};
use pigeon_crypto::{
    creation::CreationWitness,
    device::DeviceId,
    error::{DirectoryError, RecordError},
    mothers,
    prekeys::{PublicBundle, generate_static_prekeys_with_registration_id},
    registration_id::RegistrationId,
    seed::Seed,
};

use crate::profile::devices::own_observation::tests::{Scene, device, seed};

const VERSION: u64 = 1;

fn other_seed() -> Seed {
    mothers::seed_b().unwrap()
}

fn other_device() -> DeviceId {
    device(2)
}

fn own_registration(scene: &Scene) -> RegistrationId {
    scene.profile.signer().registration_id()
}

fn other_registration(scene: &Scene) -> RegistrationId {
    let own = own_registration(scene).get();
    RegistrationId::new(if own == 1 { 2 } else { 1 }).unwrap()
}

fn own_account(scene: &Scene) -> Account {
    Account::for_device(seed(), scene.own_id(), own_registration(scene))
}

fn of_another_seed(scene: &Scene) -> Account {
    Account::for_device(other_seed(), scene.own_id(), own_registration(scene))
}

fn of_another_device(scene: &Scene) -> Account {
    Account::for_device(seed(), other_device(), own_registration(scene))
}

fn of_another_registration(scene: &Scene) -> Account {
    Account::for_device(seed(), scene.own_id(), other_registration(scene))
}

/// A bundle of `device_id` that the identity of `seed` signed.
fn bundle(scene: &Scene, seed: &Seed, device_id: DeviceId) -> PublicBundle {
    let (bundle, _private) = generate_static_prekeys_with_registration_id(
        &seed.identity().unwrap(),
        device_id,
        own_registration(scene),
        &scene.clock,
    )
    .unwrap();
    bundle
}

/// What `device_bundle` refuses for the account of `seed` and `device_id`.
fn device_bundle(seed: &Seed, device_id: impl Fn(&Scene) -> DeviceId) -> Option<DirectoryError> {
    let scene = Scene::new();
    let bundle = bundle(&scene, seed, device_id(&scene));
    scene
        .profile
        .permitted_signer()
        .unwrap()
        .device_bundle(&seed_account_keys(seed).unwrap(), VERSION, &bundle)
        .err()
}

fn first_records(account: impl Fn(&Scene) -> Account) -> Option<CoreError> {
    let scene = Scene::new();
    let account = account(&scene);
    let creation = CreationWitness::for_tests(&account.identity().unwrap().public_key().unwrap());
    scene
        .profile
        .permitted_signer()
        .unwrap()
        .first_records(
            &account,
            vec![crate::test_network::network(b"public")],
            &scene.clock,
            creation,
        )
        .err()
}

fn recovery_bundle(account: impl Fn(&Scene) -> Account) -> Option<CoreError> {
    let scene = Scene::new();
    scene
        .profile
        .permitted_signer()
        .unwrap()
        .recovery_bundle(&account(&scene), VERSION, &scene.clock)
        .err()
}

fn linked_device_bundle(seed: &Seed) -> Option<CoreError> {
    let scene = Scene::new();
    scene
        .profile
        .permitted_signer()
        .unwrap()
        .linked_device_bundle(seed, VERSION, &scene.clock)
        .err()
}

const WRONG_ACCOUNT: Option<CoreError> = Some(CoreError::Directory(DirectoryError::WrongAccount));

/// The control of the refusals below: the profile's own values sign.
#[test]
fn every_method_signs_for_the_account_and_the_device_of_the_profile() {
    assert_eq!(device_bundle(&seed(), Scene::own_id), None);
    assert_eq!(first_records(own_account), None);
    assert_eq!(recovery_bundle(own_account), None);
    assert_eq!(linked_device_bundle(&seed()), None);
}

#[test]
fn device_bundle_signs_nothing_for_another_account() {
    assert_eq!(
        device_bundle(&other_seed(), Scene::own_id),
        Some(DirectoryError::WrongAccount)
    );
}

#[test]
fn device_bundle_signs_nothing_for_another_device_id() {
    assert_eq!(
        device_bundle(&seed(), |_| other_device()),
        Some(DirectoryError::WrongAccount)
    );
}

#[test]
fn first_records_sign_nothing_for_another_account() {
    assert_eq!(first_records(of_another_seed), WRONG_ACCOUNT);
}

/// The witness of another account is refused by the first list, with the
/// account, device and registration id of the profile as they are.
#[test]
fn first_records_sign_nothing_for_a_witness_of_another_account() {
    let scene = Scene::new();
    let other = other_seed().identity().unwrap().public_key().unwrap();
    let refused = scene
        .profile
        .permitted_signer()
        .unwrap()
        .first_records(
            &own_account(&scene),
            vec![crate::test_network::network(b"public")],
            &scene.clock,
            CreationWitness::for_tests(&other),
        )
        .err();
    assert_eq!(refused, Some(CoreError::Record(RecordError::WrongAccount)));
}

#[test]
fn first_records_sign_nothing_for_another_device_id() {
    assert_eq!(first_records(of_another_device), WRONG_ACCOUNT);
}

#[test]
fn first_records_sign_nothing_for_another_registration_id() {
    assert_eq!(first_records(of_another_registration), WRONG_ACCOUNT);
}

#[test]
fn recovery_bundle_signs_nothing_for_another_account() {
    assert_eq!(recovery_bundle(of_another_seed), WRONG_ACCOUNT);
}

#[test]
fn recovery_bundle_signs_nothing_for_another_device_id() {
    assert_eq!(recovery_bundle(of_another_device), WRONG_ACCOUNT);
}

#[test]
fn recovery_bundle_signs_nothing_for_another_registration_id() {
    assert_eq!(recovery_bundle(of_another_registration), WRONG_ACCOUNT);
}

#[test]
fn linked_device_bundle_signs_nothing_for_the_seed_of_another_account() {
    assert_eq!(linked_device_bundle(&other_seed()), WRONG_ACCOUNT);
}
