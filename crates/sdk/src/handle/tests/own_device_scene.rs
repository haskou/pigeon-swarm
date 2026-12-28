// SPDX-License-Identifier: AGPL-3.0-only
//! The scene that a front end drives (`test_support::OwnDeviceScene`): the re-check of its handle
//! finds the served list only after the clock moves, and each list raises the notices it is named
//! for.

use super::fixture::{network, within};
use crate::{
    OwnDeviceNoticeKind, RecheckSettings,
    handle::{Handle, OwnDeviceChange},
    own_recheck::NetworkNodes,
    test_support::OwnDeviceScene,
};

/// The kinds of the pending notices of `handle`, in the order of the list.
async fn kinds(handle: &Handle) -> Vec<OwnDeviceNoticeKind> {
    let changes = handle.own_device_notices().await.unwrap();
    changes
        .iter()
        .flat_map(OwnDeviceChange::notices)
        .map(|stored| stored.notice().kind())
        .collect()
}

/// The kinds of the notices that the re-check raises on a handle of a new scene, for the list that
/// `serve` has its directory serve after the first check.
async fn kinds_raised_by(serve: impl FnOnce(&OwnDeviceScene)) -> Vec<OwnDeviceNoticeKind> {
    let folder = tempfile::tempdir().unwrap();
    let scene = OwnDeviceScene::create(folder.path());
    let handle = scene.open().await.unwrap();
    let nodes = NetworkNodes::new(network(b"public"), vec!["node".to_owned()]);
    handle
        .start_own_list_recheck(vec![nodes], RecheckSettings::default())
        .await
        .unwrap();
    // The owner polls the re-check before it reads the next command: the first check ran, and
    // found no list. A read of the profile waits for neither.
    handle.rotation_status().await.unwrap();
    assert_eq!(kinds(&handle).await, []);
    let mut wake = handle.own_device_notice_wake();
    assert_eq!(wake.next().await, Some(()), "a new wake is ready at once");

    serve(&scene);
    handle.rotation_status().await.unwrap();
    assert_eq!(kinds(&handle).await, [], "no check was due");
    scene.advance_recheck();

    assert_eq!(wake.next().await, Some(()), "the re-check raised a notice");
    let raised = kinds(&handle).await;
    handle.close().await.unwrap();
    raised
}

#[tokio::test]
async fn the_list_that_adds_a_device_raises_one_notice_of_an_added_device() {
    let raised = within(kinds_raised_by(
        OwnDeviceScene::serve_list_that_adds_a_device,
    ))
    .await;

    assert_eq!(raised, [OwnDeviceNoticeKind::DeviceAdded]);
}

#[tokio::test]
async fn the_list_that_removes_this_device_says_so_beside_the_added_device() {
    let raised = within(kinds_raised_by(
        OwnDeviceScene::serve_list_that_removes_this_device,
    ))
    .await;

    assert!(
        raised.contains(&OwnDeviceNoticeKind::ThisDeviceRemoved),
        "{raised:?}"
    );
    assert!(
        raised.contains(&OwnDeviceNoticeKind::DeviceAdded),
        "{raised:?}"
    );
}
