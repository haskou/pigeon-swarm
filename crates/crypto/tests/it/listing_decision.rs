// SPDX-License-Identifier: AGPL-3.0-only
//! What the waiting new device decides from every answer of one rotation (ADR
//! 0025 section 9.10): real signed lists, the answers in every order asked.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_list::{
    DeviceSet, DeviceStatus, VerifiedDeviceList,
    listing::{ListingVerdict, decide_listing},
};
use pigeon_crypto::identity_records::fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList};
use pigeon_crypto::mothers::{self, Account};
use pigeon_directory_charter::DirectoryCharter;

use crate::support::{self, SEED_V1};

fn key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

struct Scene {
    signer: Account,
    first: DeviceAuthPublicKey,
    /// The key of the new device.
    new_key: DeviceAuthPublicKey,
}

impl Scene {
    fn new() -> Self {
        Self {
            signer: Account::of(SEED_V1),
            first: key(),
            new_key: key(),
        }
    }

    /// A list of `version` with the first device and the new device's key
    /// (`None` leaves it out, `Some(true)` revokes it).
    fn list(&self, version: u64, new_device: Option<bool>) -> Vec<u8> {
        let mut entries = vec![(1, self.first, false)];
        if let Some(revoked) = new_device {
            entries.push((2, self.new_key, revoked));
        }
        self.signer
            .signer()
            .device_list_for_tests(version, &support::set_of(&entries))
            .unwrap()
    }

    fn answers(&self, lists: &[&[u8]], asked: AskedNodes) -> FetchedAnswers {
        let account = self.signer.keys().account_id();
        let fetched = lists
            .iter()
            .map(|bytes| {
                FetchedDeviceList::from_node(account, bytes.to_vec(), &DirectoryCharter::mint())
            })
            .collect();
        FetchedAnswers::from_node(account, fetched, asked, &DirectoryCharter::mint()).unwrap()
    }

    fn decide(
        &self,
        held: &[u8],
        floor: u64,
        lists: &[&[u8]],
    ) -> Result<ListingVerdict, RecordError> {
        self.decide_asked(held, floor, lists, AskedNodes::Every)
    }

    fn decide_asked(
        &self,
        held: &[u8],
        floor: u64,
        lists: &[&[u8]],
        asked: AskedNodes,
    ) -> Result<ListingVerdict, RecordError> {
        let keys = self.signer.keys();
        let held_list = VerifiedDeviceList::verify(held, keys, None).unwrap();
        decide_listing(
            &self.answers(lists, asked),
            keys,
            &held_list,
            held,
            floor,
            &self.new_key,
        )
    }
}

fn id(number: u8) -> DeviceId {
    DeviceId::new(number).unwrap()
}

#[test]
fn a_list_that_links_the_key_is_kept_with_its_bytes() {
    let scene = Scene::new();
    let (held, linking) = (scene.list(1, None), scene.list(2, Some(false)));
    let ListingVerdict::Linked {
        device_id,
        list,
        bytes,
    } = scene.decide(&held, 1, &[&linking]).unwrap()
    else {
        panic!("expected Linked");
    };
    assert_eq!(device_id, id(2));
    assert_eq!(bytes, linking);
    assert_eq!(
        list.devices().status(&scene.new_key),
        Some(DeviceStatus::Active(id(2)))
    );
}

#[test]
fn a_node_that_serves_an_older_linking_list_does_not_link_when_another_serves_a_revoking_one() {
    let scene = Scene::new();
    let held = scene.list(1, None);
    let (linking, revoking) = (scene.list(2, Some(false)), scene.list(3, Some(true)));
    for answers in [[&linking, &revoking], [&revoking, &linking]] {
        let lists: Vec<&[u8]> = answers.iter().map(|bytes| bytes.as_slice()).collect();
        assert!(matches!(
            scene.decide(&held, 1, &lists).unwrap(),
            ListingVerdict::Revoked
        ));
    }
    // The control: the linking list alone links.
    assert!(matches!(
        scene.decide(&held, 1, &[&linking]).unwrap(),
        ListingVerdict::Linked { .. }
    ));
}

#[test]
fn a_node_that_serves_an_older_linking_list_does_not_link_when_the_newest_list_does_not_name_the_key()
 {
    let scene = Scene::new();
    let held = scene.list(1, None);
    let (linking, newest) = (scene.list(2, Some(false)), scene.list(3, None));
    for answers in [[&linking, &newest], [&newest, &linking]] {
        let lists: Vec<&[u8]> = answers.iter().map(|bytes| bytes.as_slice()).collect();
        let ListingVerdict::Newer { list, bytes } = scene.decide(&held, 1, &lists).unwrap() else {
            panic!("expected Newer");
        };
        assert_eq!(list.version(), 3);
        assert_eq!(bytes, newest);
    }
}

#[test]
fn the_newest_of_several_linking_lists_links_whatever_the_order_asked() {
    let scene = Scene::new();
    let held = scene.list(1, None);
    let (older, newest) = (scene.list(2, Some(false)), scene.list(4, Some(false)));
    for answers in [[&older, &newest], [&newest, &older]] {
        let lists: Vec<&[u8]> = answers.iter().map(|bytes| bytes.as_slice()).collect();
        let ListingVerdict::Linked { list, bytes, .. } = scene.decide(&held, 1, &lists).unwrap()
        else {
            panic!("expected Linked");
        };
        assert_eq!(list.version(), 4);
        assert_eq!(bytes, newest);
    }
}

#[test]
fn two_different_lists_of_the_newest_version_are_a_fork_and_link_nothing() {
    let scene = Scene::new();
    let held = scene.list(1, None);
    let (linking, other) = (
        scene.list(2, Some(false)),
        scene.signer.signer().device_list_for_tests(
            2,
            &support::set_of(&[(1, scene.first, false), (3, key(), false)]),
        ),
    );
    let other = other.unwrap();
    for answers in [[&linking, &other], [&other, &linking]] {
        let lists: Vec<&[u8]> = answers.iter().map(|bytes| bytes.as_slice()).collect();
        assert!(matches!(
            scene.decide(&held, 1, &lists).unwrap(),
            ListingVerdict::NoNews
        ));
    }
}

#[test]
fn no_list_at_or_below_the_floor_links_or_revokes() {
    let scene = Scene::new();
    let held = scene.list(1, None);
    let (linking, revoking) = (scene.list(2, Some(false)), scene.list(3, Some(true)));
    assert!(matches!(
        scene.decide(&held, 2, &[&linking]).unwrap(),
        ListingVerdict::NoNews
    ));
    assert!(matches!(
        scene.decide(&held, 3, &[&linking, &revoking]).unwrap(),
        ListingVerdict::NoNews
    ));
    // The control: one version lower, both count.
    assert!(matches!(
        scene.decide(&held, 1, &[&linking]).unwrap(),
        ListingVerdict::Linked { .. }
    ));
}

#[test]
fn the_held_list_served_again_or_no_newer_answer_is_no_news() {
    let scene = Scene::new();
    let held = scene.list(2, None);
    assert!(matches!(
        scene.decide(&held, 0, &[&held]).unwrap(),
        ListingVerdict::NoNews
    ));
    let older = scene.list(1, Some(false));
    assert!(matches!(
        scene.decide(&held, 0, &[&older, &held]).unwrap(),
        ListingVerdict::NoNews
    ));
}

#[test]
fn answers_that_do_not_verify_teach_nothing_and_a_set_with_none_that_does_is_an_error() {
    let scene = Scene::new();
    let (held, linking) = (scene.list(1, None), scene.list(2, Some(false)));
    let junk: &[u8] = b"not a device list";
    assert!(matches!(
        scene.decide(&held, 1, &[junk, &linking]).unwrap(),
        ListingVerdict::Linked { .. }
    ));
    assert!(scene.decide(&held, 1, &[junk]).is_err());
    assert!(matches!(
        scene.decide(&held, 1, &[]).unwrap(),
        ListingVerdict::NoNews
    ));
}

#[test]
fn the_keys_or_the_held_list_of_another_account_refuse_the_whole_decision() {
    let scene = Scene::new();
    let stranger = Account::of(mothers::provisioning_b());
    let held = scene.list(1, None);
    let held_list = VerifiedDeviceList::verify(&held, scene.signer.keys(), None).unwrap();
    let foreign_held = stranger
        .signer()
        .device_list_for_tests(1, &support::set_of(&[(1, key(), false)]))
        .unwrap();
    let foreign_list = VerifiedDeviceList::verify(&foreign_held, stranger.keys(), None).unwrap();
    // No answer, so no signature check could refuse a list instead.
    let answers = scene.answers(&[], AskedNodes::Every);

    // Only the keys differ.
    let keys_differ = decide_listing(
        &answers,
        stranger.keys(),
        &held_list,
        &held,
        1,
        &scene.new_key,
    );
    assert_eq!(keys_differ.err(), Some(RecordError::WrongAccount));
    // Only the held list differs.
    let held_differs = decide_listing(
        &answers,
        scene.signer.keys(),
        &foreign_list,
        &foreign_held,
        1,
        &scene.new_key,
    );
    assert_eq!(held_differs.err(), Some(RecordError::WrongAccount));
}

#[test]
fn answers_of_another_account_than_the_keys_are_refused_whole() {
    let scene = Scene::new();
    let stranger = Account::of(mothers::provisioning_b());
    let held = scene.list(1, None);
    let held_list = VerifiedDeviceList::verify(&held, scene.signer.keys(), None).unwrap();
    let foreign = FetchedAnswers::from_node(
        stranger.keys().account_id(),
        Vec::new(),
        AskedNodes::Every,
        &DirectoryCharter::mint(),
    )
    .unwrap();
    let outcome = decide_listing(
        &foreign,
        scene.signer.keys(),
        &held_list,
        &held,
        1,
        &scene.new_key,
    );
    assert_eq!(outcome.err(), Some(RecordError::WrongAccount));
}

#[test]
fn a_rotation_that_ended_early_links_nothing_but_a_revocation_still_counts() {
    let scene = Scene::new();
    let held = scene.list(1, None);
    let (linking, revoking) = (scene.list(2, Some(false)), scene.list(3, Some(true)));
    // The twin: the same linking list from a complete rotation links.
    assert!(matches!(
        scene
            .decide_asked(&held, 1, &[&linking], AskedNodes::Every)
            .unwrap(),
        ListingVerdict::Linked { .. }
    ));
    assert!(matches!(
        scene
            .decide_asked(&held, 1, &[&linking], AskedNodes::StoppedEarly)
            .unwrap(),
        ListingVerdict::NoNews
    ));
    assert!(matches!(
        scene
            .decide_asked(&held, 1, &[&linking, &revoking], AskedNodes::StoppedEarly)
            .unwrap(),
        ListingVerdict::Revoked
    ));
}

#[test]
fn a_list_that_puts_the_key_on_standby_does_not_link_it() {
    let (a, b) = (key(), key());
    let (standby, holder) = if a.serialize() < b.serialize() {
        (a, b)
    } else {
        (b, a)
    };
    let scene = Scene {
        new_key: standby,
        ..Scene::new()
    };
    let held = scene.list(1, None);
    // Two keys under one id: the larger one holds it, the smaller is standby.
    let mut own = DeviceSet::new();
    own.add(id(1), scene.first).unwrap();
    own.add(id(2), standby).unwrap();
    let mut rival = DeviceSet::new();
    rival.add(id(2), holder).unwrap();
    let served = scene
        .signer
        .signer()
        .device_list_for_tests(2, &own.merge(&rival).unwrap())
        .unwrap();
    let ListingVerdict::Newer { list, .. } = scene.decide(&held, 1, &[&served]).unwrap() else {
        panic!("expected Newer");
    };
    assert_eq!(
        list.devices().status(&standby),
        Some(DeviceStatus::Standby(id(2)))
    );
}

#[test]
fn a_list_signed_by_another_account_is_an_error_even_when_it_lists_the_key() {
    let scene = Scene::new();
    let held = scene.list(1, None);
    let foreign = Account::of(mothers::provisioning_b())
        .signer()
        .device_list_for_tests(
            2,
            &support::set_of(&[(1, scene.first, false), (2, scene.new_key, false)]),
        )
        .unwrap();
    assert!(scene.decide(&held, 1, &[&foreign]).is_err());
}

#[test]
fn an_older_revoking_list_and_another_list_at_the_held_version_are_no_news() {
    let scene = Scene::new();
    let held = scene.list(5, None);
    let older_revoking = scene.list(3, Some(true));
    assert!(matches!(
        scene.decide(&held, 5, &[&older_revoking]).unwrap(),
        ListingVerdict::NoNews
    ));
    let other_at_held = scene.list(5, Some(false));
    assert!(matches!(
        scene.decide(&held, 5, &[&other_at_held]).unwrap(),
        ListingVerdict::NoNews
    ));
}

#[test]
fn a_fork_below_the_newest_version_blocks_a_linking_newest_list() {
    let scene = Scene::new();
    let held = scene.list(1, None);
    let (one, newest) = (scene.list(2, None), scene.list(3, Some(false)));
    let two = scene
        .signer
        .signer()
        .device_list_for_tests(
            2,
            &support::set_of(&[(1, scene.first, false), (3, key(), false)]),
        )
        .unwrap();
    for lists in [[&one, &two, &newest], [&newest, &two, &one]] {
        let lists: Vec<&[u8]> = lists.iter().map(|bytes| bytes.as_slice()).collect();
        assert!(matches!(
            scene.decide(&held, 1, &lists).unwrap(),
            ListingVerdict::NoNews
        ));
    }
    // The control: without the second list of version 2 the newest links.
    assert!(matches!(
        scene.decide(&held, 1, &[&one, &newest]).unwrap(),
        ListingVerdict::Linked { .. }
    ));
}
