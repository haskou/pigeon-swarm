// SPDX-License-Identifier: AGPL-3.0-only
//! The local name of an own device in a real profile, over lists that the account really signed: it
//! stands under the device key, only a key that the own list shows takes one, and it is in no row
//! of the profile but its own. The rule of the text and the layout of the row are held at the store
//! (`pigeon_store::local_names`), the calls in `handle/tests/own_device_names.rs`.

use pigeon_crypto::{device_auth::DeviceAuthPublicKey, identity_records::device_list::DeviceSet};
use pigeon_store::local_names::{LocalName, device_record_name};

use crate::{
    error::SdkError,
    identifiers::DeviceAuthPublicKey as SdkKey,
    own_devices::{OwnDeviceRow, OwnDeviceState},
    profile::devices::own_observation::tests::{Scene, device, key_larger_than, new_key},
    test_support::signing::live,
};

fn set(scene: &Scene, key: &DeviceAuthPublicKey, text: &str) -> Result<(), SdkError> {
    scene
        .profile
        .set_own_device_local_name(&SdkKey::from_crypto(*key), &LocalName::new(text).unwrap())
}

fn clear(scene: &Scene, key: &DeviceAuthPublicKey) -> Result<(), SdkError> {
    scene
        .profile
        .clear_own_device_local_name(&SdkKey::from_crypto(*key))
}

/// Keeps version `version` of the own list, with `devices`, as a list that arrived.
fn keep(scene: &Scene, version: u64, devices: &DeviceSet) {
    let list = scene.list(version, devices);
    scene.receive(&list).unwrap();
    scene.keep_plain(&list).unwrap();
}

/// A profile whose list holds this device and `sibling` under id 2, and the devices of that list.
fn beside(sibling: DeviceAuthPublicKey) -> (Scene, DeviceSet) {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    devices.add(device(2), sibling).unwrap();
    keep(&scene, 2, &devices);
    (scene, devices)
}

fn row_of(scene: &Scene, key: &DeviceAuthPublicKey) -> OwnDeviceRow {
    scene
        .profile
        .own_device_rows()
        .unwrap()
        .into_iter()
        .find(|row| row.key().as_crypto() == key)
        .unwrap()
}

/// The state and the name that the row of `key` shows.
fn shown(scene: &Scene, key: &DeviceAuthPublicKey) -> (OwnDeviceState, Option<String>) {
    let row = row_of(scene, key);
    (row.state(), row.local_name().map(str::to_owned))
}

fn named(state: OwnDeviceState, name: &str) -> (OwnDeviceState, Option<String>) {
    (state, Some(name.to_owned()))
}

#[test]
fn a_key_that_takes_over_the_id_of_a_named_device_takes_no_name_with_it() {
    let first = new_key();
    let (scene, devices) = beside(first);
    set(&scene, &first, "Phone").unwrap();
    assert_eq!(
        shown(&scene, &first),
        named(OwnDeviceState::Active, "Phone")
    );

    let second = key_larger_than(&first);
    let mut outranking = scene.first_devices();
    outranking.add(device(2), second).unwrap();
    keep(&scene, 3, &devices.merge(&outranking).unwrap());

    assert_eq!(
        row_of(&scene, &first).device_id(),
        row_of(&scene, &second).device_id(),
        "premise: one id"
    );
    assert_eq!(shown(&scene, &second), (OwnDeviceState::Active, None));
    assert_eq!(
        shown(&scene, &first),
        named(OwnDeviceState::Standby, "Phone")
    );

    set(&scene, &second, "Tablet").unwrap();

    assert_eq!(
        shown(&scene, &second),
        named(OwnDeviceState::Active, "Tablet")
    );
    assert_eq!(
        shown(&scene, &first),
        named(OwnDeviceState::Standby, "Phone")
    );
}

#[test]
fn a_key_that_the_own_list_does_not_show_is_refused_and_nothing_is_written() {
    let sibling = new_key();
    let (scene, _) = beside(sibling);
    set(&scene, &sibling, "Phone").unwrap();
    let before = Scene::every_record(&scene.profile);
    let stranger = new_key();

    assert_eq!(
        set(&scene, &stranger, "Stranger"),
        Err(SdkError::UnknownOwnDevice)
    );
    assert_eq!(clear(&scene, &stranger), Err(SdkError::UnknownOwnDevice));

    assert_eq!(Scene::every_record(&scene.profile), before);
}

/// A profile before its first list shows no device, so not even its own key takes a name.
#[test]
fn a_profile_with_no_own_list_names_no_device() {
    let scene = Scene::new();
    let before = Scene::every_record(&scene.profile);

    assert_eq!(
        set(&scene, &scene.own_key(), "Laptop"),
        Err(SdkError::UnknownOwnDevice)
    );

    assert_eq!(Scene::every_record(&scene.profile), before);
}

#[test]
fn a_removed_device_keeps_its_name_and_can_be_renamed() {
    let sibling = new_key();
    let (scene, mut devices) = beside(sibling);
    set(&scene, &sibling, "Phone").unwrap();

    devices.revoke(&sibling).unwrap();
    keep(&scene, 3, &devices);

    assert_eq!(
        shown(&scene, &sibling),
        named(OwnDeviceState::Revoked, "Phone")
    );
    set(&scene, &sibling, "Lost phone").unwrap();
    assert_eq!(
        shown(&scene, &sibling),
        named(OwnDeviceState::Revoked, "Lost phone")
    );
}

#[test]
fn this_device_has_a_name_and_keeps_it_when_it_is_removed() {
    let scene = Scene::new();
    scene.baseline();
    let own = scene.own_key();
    set(&scene, &own, "Laptop").unwrap();
    assert!(row_of(&scene, &own).is_this_device());
    assert_eq!(shown(&scene, &own), named(OwnDeviceState::Active, "Laptop"));

    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    devices.revoke(&own).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();

    assert_eq!(
        shown(&scene, &own),
        named(OwnDeviceState::Removed, "Laptop")
    );
}

#[test]
fn a_damaged_name_hides_no_row_and_no_state_and_a_set_or_a_clear_repairs_it() {
    let sibling = new_key();
    let (scene, _) = beside(sibling);
    let own = scene.own_key();
    set(&scene, &own, "Laptop").unwrap();
    let damage = || {
        let record = device_record_name(&sibling);
        scene.profile.plant_table_row(&record, &[9, 9, 9]);
    };
    damage();

    assert_eq!(scene.profile.own_device_rows().unwrap().len(), 2);
    assert_eq!(shown(&scene, &sibling), (OwnDeviceState::Active, None));
    assert_eq!(shown(&scene, &own), named(OwnDeviceState::Active, "Laptop"));

    set(&scene, &sibling, "Phone").unwrap();
    assert_eq!(
        shown(&scene, &sibling),
        named(OwnDeviceState::Active, "Phone")
    );
    damage();
    clear(&scene, &sibling).unwrap();
    let records = Scene::every_record(&scene.profile);
    assert!(!records.contains_key(&device_record_name(&sibling)));
}

/// A full list drops a revoked key below its floor, and the row of the key goes with it.
#[test]
fn the_name_of_a_key_that_a_compaction_dropped_goes_with_the_next_change() {
    let sibling = new_key();
    let (scene, mut devices) = beside(sibling);
    let own = scene.own_key();
    set(&scene, &sibling, "Phone").unwrap();
    devices.revoke(&sibling).unwrap();
    keep(&scene, 3, &devices);
    let full = scene.checkpoint_list(50, 4, 1, &[live(1, own, 1)]);
    scene.receive(&full).unwrap();
    scene.keep_plain(&full).unwrap();
    assert_eq!(
        scene.profile.own_device_rows().unwrap().len(),
        1,
        "premise: the list shows this device alone"
    );

    set(&scene, &own, "Laptop").unwrap();

    let records = Scene::every_record(&scene.profile);
    assert!(!records.contains_key(&device_record_name(&sibling)));
    assert!(records.contains_key(&device_record_name(&own)));
}

#[test]
fn a_name_is_in_no_record_of_the_profile_but_its_own_also_after_the_next_list() {
    const LABEL: &str = "Zq-label-5512-for-the-user-only";
    let sibling = new_key();
    let (scene, mut devices) = beside(sibling);
    set(&scene, &sibling, LABEL).unwrap();
    devices.revoke(&sibling).unwrap();
    keep(&scene, 3, &devices);

    let holding: Vec<String> = Scene::every_record(&scene.profile)
        .into_iter()
        .filter(|(name, value)| {
            name.contains(LABEL)
                || value
                    .windows(LABEL.len())
                    .any(|part| part == LABEL.as_bytes())
        })
        .map(|(name, _)| name)
        .collect();

    assert_eq!(holding, [device_record_name(&sibling)]);
}
