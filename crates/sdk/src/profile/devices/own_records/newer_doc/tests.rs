// SPDX-License-Identifier: AGPL-3.0-only
//! The change of the kept document alone, and a list that is kept after it, in a real profile.

use pigeon_core::own_doc::VerifiedOwnDoc;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::error::{OwnRecordError, StoreError};

use crate::{
    error::SdkError,
    profile::{
        UnreachedReason,
        own_observation::tests::Scene,
        revocation_reach::tests::{PRIVATE, PUBLIC, TwoNetworks, all_wait, kept_list},
    },
    test_network::network,
};

const WORK: &str = "work";
const ALL: [&str; 3] = [PRIVATE, PUBLIC, WORK];

fn verified(scene: &Scene, doc: Vec<u8>) -> VerifiedOwnDoc {
    VerifiedOwnDoc::verify(doc, &scene.keys()).unwrap()
}

/// Replaces the kept document of `scene` by the next one, which lists [`ALL`].
fn replace(scene: &Scene, joined: Option<&NetworkId>) -> Result<(), SdkError> {
    let kept = verified(scene, scene.kept_doc());
    let next = verified(scene, scene.doc(kept.version() + 1, &ALL));
    scene.profile.replace_own_doc(&kept, &next, joined)
}

#[test]
fn a_newer_document_leaves_the_list_as_it_is() {
    let account = TwoNetworks::new();

    replace(&account.scene, None).unwrap();

    assert_eq!(account.kept(), account.list);
    assert_eq!(account.scene.profile.account_networks().unwrap().len(), 3);
}

/// A publication of a list reads the document before its requests.
#[test]
fn a_list_that_is_kept_with_an_older_document_does_not_bring_it_back() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    replace(scene, None).unwrap();
    let newer = scene.kept_doc();
    let next = scene.joined_list(3, &account.devices, &[]);

    // The document of the scene is the first one.
    scene.keep_joined(next).unwrap();

    let list = kept_list(scene);
    assert_ne!(list, account.list);
    assert_eq!(scene.kept_doc(), newer);
}

/// Two documents of one version are a fork, and neither one stands in for the other.
#[test]
fn a_list_that_is_kept_with_another_document_of_the_same_version_is_refused() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let kept = scene.kept_doc();
    let fork = scene.doc(verified(scene, kept.clone()).version(), &ALL);
    let next = scene.joined_list(3, &account.devices, &[]);

    let refused = scene
        .profile
        .keep_joined_records(&scene.account_id(), &fork, next)
        .map(drop);

    let not_newer = StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer);
    assert_eq!(refused, Err(not_newer.into()));
    assert_eq!(scene.kept_doc(), kept);
    assert_eq!(account.kept(), account.list);
}

#[test]
fn a_document_that_was_decided_over_another_one_is_not_kept() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let decided_over = verified(scene, scene.kept_doc());
    replace(scene, None).unwrap();
    let kept = scene.kept_doc();
    let late = verified(scene, scene.doc(9, &[PUBLIC]));

    let refused = scene.profile.replace_own_doc(&decided_over, &late, None);

    let changed = StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged);
    assert_eq!(refused, Err(changed.into()));
    assert_eq!(scene.kept_doc(), kept);
}

#[test]
fn a_document_that_is_not_newer_and_one_for_a_removed_device_are_refused() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let kept = verified(scene, scene.kept_doc());
    let fork = verified(scene, scene.doc(kept.version(), &ALL));

    let refused = scene.profile.replace_own_doc(&kept, &fork, None);

    let not_newer = StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer);
    assert_eq!(refused, Err(not_newer.into()));

    let removed = Scene::in_networks(&[PUBLIC.as_bytes()]);
    removed.remove_this_device();
    assert_eq!(replace(&removed, None), Err(SdkError::OwnDeviceRemoved));
    assert_eq!(removed.kept_doc(), removed.identity_doc());
}

/// A backup, or a recovery that another handle ends meanwhile, can hold the mark.
#[test]
fn the_unconfirmed_mark_stays_with_a_newer_document() {
    let scene = Scene::in_networks(&[PUBLIC.as_bytes()]);
    let list = scene.list(1, &scene.first_devices());
    let (account_id, doc) = (scene.account_id(), scene.identity_doc());
    let profile = &scene.profile;
    profile
        .keep_first_unconfirmed_records(&account_id, &doc, &list)
        .unwrap();

    replace(&scene, None).unwrap();

    assert!(profile.listing_unconfirmed().unwrap());
}

/// The owner of a network gets every known revocation in the member file, so the network that the
/// account joins waits only while another one does.
#[test]
fn a_network_that_the_account_joins_waits_only_while_another_one_does() {
    let work = network(WORK.as_bytes());
    let settled = TwoNetworks::new();
    replace(&settled.scene, Some(&work)).unwrap();
    assert_eq!(settled.waiting(), []);

    let account = TwoNetworks::new();
    let scene = &account.scene;
    let revoking = scene.list(3, &account.devices_without(&[account.second]));
    let (account_id, keys) = (scene.account_id(), scene.keys());
    let profile = &scene.profile;
    profile
        .observe_served_own_list(&account_id, &keys, &revoking)
        .unwrap();
    replace(scene, Some(&work)).unwrap();

    assert_eq!(
        account.waiting(),
        all_wait(&ALL, UnreachedReason::NextCheck)
    );
}

#[test]
fn a_damaged_record_of_the_waiting_networks_stops_no_document() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let name = "own.revocation_unreached.v1";
    let damaged = [1, 1, 9, b'x'];
    scene.damage(name, &damaged);

    replace(scene, Some(&network(WORK.as_bytes()))).unwrap();

    assert_eq!(scene.profile.account_networks().unwrap().len(), 3);
    assert_eq!(Scene::every_record(&scene.profile)[name], damaged);
}
