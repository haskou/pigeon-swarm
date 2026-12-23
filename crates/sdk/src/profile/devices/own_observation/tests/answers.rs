// SPDX-License-Identifier: AGPL-3.0-only
//! The answer call, the pending query and the report at unlock (ADR 0027
//! sections 2.4 and 2.5).

use std::time::Duration;

use pigeon_crypto::identity_records::device_list::observation::notice::NoticeAnswerState as StoredAnswerState;

use super::{Scene, device, new_key};
use crate::profile::devices::own_observation::{
    AnswerError, ChangeId, NoticeAnswer, OwnDeviceEvent,
};

/// A scene whose profile holds one pending change, and that change's id.
fn scene_with_a_pending_change() -> (Scene, ChangeId) {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    let change = ChangeId::from_store(scene.pending()[0].change_id());
    (scene, change)
}

#[test]
fn the_pending_notices_of_the_profile_carry_every_field_the_store_gave_them() {
    let scene = Scene::new();
    scene.baseline();
    scene.clock.advance(Duration::from_secs(500));
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    devices.add(device(3), new_key()).unwrap();
    scene.receive(&scene.list(3, &devices)).unwrap();

    let stored = scene.pending();
    let pending = scene.profile.pending_own_device_notices().unwrap();

    assert_eq!(
        stored.len(),
        2,
        "one notice for each device the lists added"
    );
    assert_eq!(pending.len(), stored.len());
    let mut versions = Vec::new();
    for (notice, lower) in pending.iter().zip(&stored) {
        assert_eq!(notice.notice_id().get(), lower.notice_id().get());
        assert_eq!(notice.change_id().get(), lower.change_id().get());
        assert_eq!(notice.list_version(), lower.list_version());
        versions.push(notice.list_version());
        assert_eq!(
            notice.raised_at_unix_seconds(),
            lower.raised_at_unix_seconds()
        );
        assert_eq!(notice.removed_count(), lower.removed_count());
        assert_eq!(
            format!("{:?}", notice.answer()),
            format!("{:?}", lower.answer())
        );
    }
    assert_eq!(versions, [2, 3]);
}

#[test]
fn the_answer_moves_a_change_out_of_pending_and_nothing_else() {
    let (scene, change) = scene_with_a_pending_change();
    let before = scene
        .profile
        .observed_device_set(&scene.account_id())
        .unwrap();

    scene
        .profile
        .answer_own_device_list_change(change, NoticeAnswer::Mine)
        .unwrap();

    assert_eq!(scene.pending(), []);
    let answered = pigeon_store::own_device_notices::notices(&scene.profile.database).unwrap();
    assert_eq!(answered.len(), 1);
    assert_eq!(answered[0].answer(), StoredAnswerState::Mine);
    assert_eq!(
        scene
            .profile
            .observed_device_set(&scene.account_id())
            .unwrap(),
        before,
        "an answer touches no observed set"
    );
}

#[test]
fn a_second_answer_is_refused_with_a_typed_error_and_changes_nothing() {
    let (scene, change) = scene_with_a_pending_change();
    scene
        .profile
        .answer_own_device_list_change(change, NoticeAnswer::NotMine)
        .unwrap();

    let again = scene
        .profile
        .answer_own_device_list_change(change, NoticeAnswer::Mine);

    assert_eq!(again, Err(AnswerError::AlreadyAnswered));
    let held = pigeon_store::own_device_notices::notices(&scene.profile.database).unwrap();
    assert_eq!(held[0].answer(), StoredAnswerState::NotMine);
}

#[test]
fn an_answer_for_a_change_that_does_not_exist_is_a_typed_error() {
    let (scene, _change) = scene_with_a_pending_change();

    let unknown = scene
        .profile
        .answer_own_device_list_change(ChangeId::new(999), NoticeAnswer::Mine);

    assert_eq!(unknown, Err(AnswerError::UnknownChange));
    assert_eq!(scene.pending().len(), 1);
}

#[test]
fn a_notice_raised_before_a_restart_is_the_first_event_of_the_next_unlock() {
    let (scene, change) = scene_with_a_pending_change();
    let raised = scene.pending_through_the_api();

    let scene = scene.restart();
    let mut events = scene.profile.own_device_events().unwrap().unwrap();

    match events.try_next() {
        Some(OwnDeviceEvent::PendingOwnDeviceListNotices { notices }) => {
            assert_eq!(notices, raised);
            assert_eq!(notices[0].change_id(), change);
        }
        other => panic!("expected the pending report first, got {other:?}"),
    }
    assert!(events.try_next().is_none());
}

#[test]
fn an_unlock_with_nothing_pending_reports_nothing() {
    let scene = Scene::new();
    scene.baseline();

    let scene = scene.restart();
    let mut events = scene.profile.own_device_events().unwrap().unwrap();

    assert!(events.try_next().is_none());
}

#[test]
fn the_event_stream_is_handed_out_once() {
    let scene = Scene::new();

    assert!(scene.profile.own_device_events().unwrap().is_some());
    assert!(scene.profile.own_device_events().unwrap().is_none());
}

#[test]
fn an_answered_change_is_not_reported_again_at_the_next_unlock() {
    let (scene, change) = scene_with_a_pending_change();
    scene
        .profile
        .answer_own_device_list_change(change, NoticeAnswer::Mine)
        .unwrap();

    let scene = scene.restart();
    let mut events = scene.profile.own_device_events().unwrap().unwrap();

    assert!(events.try_next().is_none());
}
