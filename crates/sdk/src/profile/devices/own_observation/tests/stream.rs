// SPDX-License-Identifier: AGPL-3.0-only
//! The stream of events is made when it is taken, from the store; the wake does not depend on it;
//! the open reads the layout of the notices record and no key (ADR 0027 section 2.5, ADR 0028
//! sections 2.9 and 2.10).

use std::{cell::Cell, rc::Rc};

use pigeon_crypto::{
    identity_records::device_list::{
        DeviceSet,
        observation::notice::{NoticeAnswerState, OwnDeviceNoticeKind},
    },
    work_count,
};
use pigeon_store::error::{OwnDeviceError, StoreError};

use super::{
    Scene, device, new_key,
    planted::{PlantedNotice, PlantedSubject, notices_record},
};
use crate::{
    error::SdkError,
    profile::devices::own_observation::{OwnDeviceEvent, set_before_read_back},
};

const NOTICES_RECORD: &str = "own.device_list_notices.v1";

/// A list at `version` that adds one device to the ones before it, handed to the profile.
fn add_a_device(scene: &Scene, devices: &mut DeviceSet, version: u64) {
    devices
        .add(device(u8::try_from(version).unwrap()), new_key())
        .unwrap();
    scene.receive(&scene.list(version, devices)).unwrap();
}

/// The notices record of `count` pending `DeviceAdded` notices, each in a change of its own,
/// naming `distinct` keys in turn.
fn full_record(count: usize, distinct: usize) -> Vec<u8> {
    let keys: Vec<_> = (0..distinct).map(|_| new_key().serialize()).collect();
    let planted: Vec<PlantedNotice> = (0..count)
        .map(|index| PlantedNotice {
            change: u64::try_from(index).unwrap() + 1,
            kind: OwnDeviceNoticeKind::DeviceAdded,
            answer: NoticeAnswerState::Pending,
            subject: PlantedSubject::Key {
                device_id: 2,
                key: keys[index % distinct],
            },
        })
        .collect();
    notices_record(&planted)
}

#[test]
fn a_raise_with_no_stream_taken_reads_nothing_back_and_still_wakes() {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    let wake = scene.profile.own_device_notice_wake();
    let reads = Rc::new(Cell::new(0_u32));
    let counted = Rc::clone(&reads);
    let _armed = set_before_read_back(move || {
        counted.set(counted.get() + 1);
        Ok(())
    });
    assert!(!wake.has_changed().unwrap());

    add_a_device(&scene, &mut devices, 2);

    assert_eq!(
        reads.get(),
        0,
        "no stream was taken, so nothing is read back"
    );
    assert!(wake.has_changed().unwrap(), "the commit woke the handle");
    assert_eq!(scene.pending().len(), 1);
}

#[test]
fn the_wake_fires_when_the_notices_cannot_be_read_back() {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    let mut events = scene.profile.own_device_events().unwrap().unwrap();
    let wake = scene.profile.own_device_notice_wake();
    let _armed = set_before_read_back(|| {
        Err(StoreError::OwnDevice(
            OwnDeviceError::OwnDeviceNoticesMalformed,
        ))
    });

    add_a_device(&scene, &mut devices, 2);

    assert!(
        wake.has_changed().unwrap(),
        "the wake does not wait for the read-back"
    );
    assert_eq!(scene.pending().len(), 1, "the notice is stored");
    assert!(events.try_next().is_none(), "the event could not be made");
}

#[test]
fn the_stream_taken_after_a_commit_starts_with_the_pending_notices_and_repeats_none() {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    add_a_device(&scene, &mut devices, 2);
    let raised = scene.pending_through_the_api();
    assert_eq!(raised.len(), 1);

    let mut events = scene.profile.own_device_events().unwrap().unwrap();

    match events.try_next() {
        Some(OwnDeviceEvent::PendingOwnDeviceListNotices { notices }) => {
            assert_eq!(notices, raised);
        }
        other => panic!("expected the pending report first, got {other:?}"),
    }
    assert!(
        events.try_next().is_none(),
        "the commit before the stream queued nothing"
    );
    add_a_device(&scene, &mut devices, 3);
    match events.try_next() {
        Some(OwnDeviceEvent::OwnDeviceListNotice { notices, .. }) => {
            assert_eq!(notices.len(), 1);
            assert_ne!(notices[0], raised[0]);
        }
        other => panic!("expected the change event, got {other:?}"),
    }
    assert!(events.try_next().is_none());
}

#[test]
fn a_stream_whose_notices_do_not_decode_is_an_error() {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    add_a_device(&scene, &mut devices, 2);
    scene.damage(NOTICES_RECORD, &[0x09]);

    assert!(matches!(
        scene.profile.own_device_events(),
        Err(SdkError::OwnRecordInvalid(_))
    ));
    assert!(matches!(
        scene.profile.pending_own_device_notices(),
        Err(SdkError::OwnRecordInvalid(_))
    ));
    // No stream was made: once the record reads again, the stream is handed out.
    scene.profile.database.delete(NOTICES_RECORD).unwrap();
    assert!(scene.profile.own_device_events().unwrap().is_some());
}

#[test]
fn an_open_with_full_notices_checks_no_key_of_them() {
    let scene = Scene::new();
    scene.baseline();
    work_count::reset();
    let scene = scene.restart();
    let without = work_count::take().canonical_key_checks;
    scene.damage(NOTICES_RECORD, &full_record(3_199, 1_024));

    work_count::reset();
    let scene = scene.restart();
    let with = work_count::take().canonical_key_checks;

    assert_eq!(
        with, without,
        "the open reads the layout of the notices, no key"
    );
    let (pending, checks) = {
        work_count::reset();
        let pending = scene.profile.pending_own_device_notices().unwrap();
        (pending, work_count::take().canonical_key_checks)
    };
    assert_eq!(pending.len(), 3_199);
    assert_eq!(checks, 1_024, "each distinct key once");
}

#[test]
fn a_notices_record_of_another_layout_still_refuses_the_open() {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    add_a_device(&scene, &mut devices, 2);
    scene.damage(NOTICES_RECORD, &[0x09]);
    let Scene {
        directory: _directory,
        path,
        profile,
        clock,
        ..
    } = scene;
    drop(profile);

    assert!(
        crate::profile::Profile::open_or_create_in(
            &path,
            super::PASSWORD.as_bytes(),
            super::SEED,
            &crate::new_device_draft::ProfileEnvironment::for_open()
                .with_wall_clock(clock.wall_clock()),
        )
        .is_err()
    );
}
