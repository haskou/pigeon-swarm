// SPDX-License-Identifier: AGPL-3.0-only
//! The name a user gives a device of his account, through the owned handle: it is set, replaced,
//! cleared and read in the row of the device, kept across a reopen, and refused for a key that the
//! own list does not show and by a handle that ended. What a name does to each state of a device
//! is held at the profile (`profile/own_device_local_name`), the rule of the text at the store.

use std::{path::PathBuf, sync::Arc};

use pigeon_platform::clock::SystemClock;

use super::{
    fixture::{runtime, within},
    net::{Net, Script},
};
use crate::{
    OwnDeviceRow, OwnDeviceState, Profile,
    error::SdkError,
    handle::{Handle, HandleError, HandleLimits, LocalName},
    identifiers::DeviceAuthPublicKey,
    new_device_draft::ProfileEnvironment,
    profile::devices::own_observation::tests::{PASSWORD, Scene, device, new_key},
};

/// A profile file whose own list holds this device and one more, closed.
struct Account {
    _directory: tempfile::TempDir,
    path: PathBuf,
    own: DeviceAuthPublicKey,
    sibling: DeviceAuthPublicKey,
}

impl Account {
    fn with_two_devices() -> Self {
        let scene = Scene::new();
        scene.baseline();
        let sibling = new_key();
        let mut devices = scene.first_devices();
        devices.add(device(2), sibling).unwrap();
        let list = scene.list(2, &devices);
        scene.receive(&list).unwrap();
        scene.keep_plain(&list).unwrap();
        let own = scene.own_key();
        let Scene {
            directory, path, ..
        } = scene;
        Self {
            _directory: directory,
            path,
            own: DeviceAuthPublicKey::from_crypto(own),
            sibling: DeviceAuthPublicKey::from_crypto(sibling),
        }
    }

    async fn open(&self) -> Handle {
        let path = self.path.clone();
        Handle::spawn_on(
            runtime(),
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Script::new()),
            move || {
                let environment = ProfileEnvironment::for_open();
                Profile::open_existing_in(&path, PASSWORD.as_bytes(), &environment)
            },
        )
        .await
        .unwrap()
    }
}

fn local(text: &str) -> LocalName {
    LocalName::new(text).unwrap()
}

async fn row_of(handle: &Handle, key: &DeviceAuthPublicKey) -> OwnDeviceRow {
    let rows = handle.own_devices().await.unwrap();
    assert_eq!(rows.len(), 2);
    rows.into_iter().find(|row| row.key() == key).unwrap()
}

async fn name_of(handle: &Handle, key: &DeviceAuthPublicKey) -> Option<String> {
    row_of(handle, key).await.local_name().map(str::to_owned)
}

#[tokio::test]
async fn a_name_is_set_replaced_and_cleared_in_the_row_of_its_device_alone() {
    within(async {
        let account = Account::with_two_devices();
        let handle = account.open().await;
        let (own, sibling) = (&account.own, &account.sibling);
        assert_eq!(name_of(&handle, sibling).await, None);

        handle
            .set_own_device_local_name(sibling, local("Phone"))
            .await
            .unwrap();
        let row = row_of(&handle, sibling).await;
        assert_eq!(row.local_name(), Some("Phone"));
        assert_eq!(row.state(), OwnDeviceState::Active, "one read gives both");
        assert_eq!(name_of(&handle, own).await, None);

        let longest = "n".repeat(128);
        handle
            .set_own_device_local_name(sibling, local(&longest))
            .await
            .unwrap();
        handle
            .set_own_device_local_name(own, local("Laptop"))
            .await
            .unwrap();
        assert_eq!(name_of(&handle, sibling).await, Some(longest));

        handle.clear_own_device_local_name(sibling).await.unwrap();
        handle.clear_own_device_local_name(sibling).await.unwrap();
        assert_eq!(name_of(&handle, sibling).await, None);
        assert_eq!(name_of(&handle, own).await.as_deref(), Some("Laptop"));
    })
    .await;
}

#[tokio::test]
async fn a_key_that_no_row_has_is_the_unknown_own_device_error() {
    within(async {
        let account = Account::with_two_devices();
        let handle = account.open().await;
        let stranger = DeviceAuthPublicKey::from_crypto(new_key());

        let set = handle
            .set_own_device_local_name(&stranger, local("Nobody"))
            .await;
        let cleared = handle.clear_own_device_local_name(&stranger).await;

        for refused in [set, cleared] {
            assert!(
                matches!(refused, Err(HandleError::Sdk(SdkError::UnknownOwnDevice))),
                "{refused:?}"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn a_closed_profile_takes_no_name_and_gives_the_stored_one_when_it_is_open_again() {
    within(async {
        let account = Account::with_two_devices();
        let handle = account.open().await;
        let sibling = &account.sibling;
        handle
            .set_own_device_local_name(sibling, local("Phone"))
            .await
            .unwrap();

        let ended = handle.clone();
        handle.close().await.unwrap();
        let set = ended.set_own_device_local_name(sibling, local("Late"));
        assert!(matches!(set.await, Err(HandleError::Closed)));
        let cleared = ended.clear_own_device_local_name(sibling);
        assert!(matches!(cleared.await, Err(HandleError::Closed)));

        let handle = account.open().await;
        assert_eq!(name_of(&handle, sibling).await.as_deref(), Some("Phone"));
    })
    .await;
}
