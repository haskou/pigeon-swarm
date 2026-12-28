// SPDX-License-Identifier: AGPL-3.0-only
//! `Handle::own_devices` reaches the owner thread and gives the rows that the profile builds from
//! its held own list and its observed set. The state of each key is decided once, in
//! `own_devices.rs` (`rows_from`); here the profile holds an active, a standby and a revoked
//! device besides its own, and the handle's rows must be the profile's rows.

use std::sync::Arc;

use pigeon_platform::clock::SystemClock;

use super::{
    fixture::{runtime, within},
    net::{Net, Script},
};
use crate::{
    OwnDeviceRow, OwnDeviceState,
    handle::{Handle, HandleError, HandleLimits},
    profile::devices::own_observation::tests::{Scene, device, key_larger_than, new_key},
};

/// A scene that keeps version 2 of its list: this device (active, id 1), a sibling that a larger
/// key outranks on id 2 (standby), that larger key (active, id 2) and a revoked sibling (id 3).
fn scene_with_every_state() -> Scene {
    let scene = Scene::new();
    scene.baseline();
    let standby = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), standby).unwrap();
    let mut outranking = scene.first_devices();
    outranking
        .add(device(2), key_larger_than(&standby))
        .unwrap();
    let mut devices = devices.merge(&outranking).unwrap();
    let revoked = new_key();
    devices.add(device(3), revoked).unwrap();
    devices.revoke(&revoked).unwrap();
    let list = scene.list(2, &devices);
    scene.receive(&list).unwrap();
    scene.keep_plain(&list).unwrap();
    scene
}

async fn handle_over(scene: Scene) -> Handle {
    let profile = scene.profile;
    Handle::spawn_on(
        runtime(),
        HandleLimits::default(),
        Arc::new(SystemClock),
        Net(Script::new()),
        move || Ok(profile),
    )
    .await
    .unwrap()
}

/// Kills: a command that answers another list, an empty list, rows read from the network, and a
/// handle that derives a state of its own.
#[tokio::test]
async fn the_rows_are_the_rows_of_the_profile_with_every_state() {
    within(async {
        let scene = scene_with_every_state();
        let expected = scene.profile.own_device_rows().unwrap();
        let states: Vec<OwnDeviceState> = expected.iter().map(OwnDeviceRow::state).collect();
        for state in [
            OwnDeviceState::Active,
            OwnDeviceState::Standby,
            OwnDeviceState::Revoked,
        ] {
            assert!(
                states.contains(&state),
                "premise: a {state} row in {states:?}"
            );
        }
        assert_eq!(
            expected.iter().filter(|row| row.is_this_device()).count(),
            1,
            "premise: one row is this device"
        );
        let handle = handle_over(scene).await;

        let rows = handle.own_devices().await.unwrap();

        assert!(rows == expected);
    })
    .await;
}

/// The positive twin of the refusal: a profile that holds no own list has no rows, and the call
/// is no error.
#[tokio::test]
async fn a_profile_with_no_own_list_reads_no_rows() {
    within(async {
        let scene = Scene::new();
        let handle = handle_over(scene).await;

        assert!(handle.own_devices().await.unwrap().is_empty());
    })
    .await;
}

/// The refusal is the one of every read command of a handle that ended: `Closed`, for the call
/// made after `close` and for the clone of the handle.
#[tokio::test]
async fn a_closed_handle_refuses_the_call_as_every_read_does() {
    within(async {
        let scene = scene_with_every_state();
        let handle = handle_over(scene).await;
        let clone = handle.clone();
        assert!(handle.own_devices().await.is_ok(), "premise: open");

        handle.close().await.unwrap();

        assert!(matches!(
            handle.own_devices().await,
            Err(HandleError::Closed)
        ));
        assert!(matches!(
            clone.own_devices().await,
            Err(HandleError::Closed)
        ));
    })
    .await;
}
