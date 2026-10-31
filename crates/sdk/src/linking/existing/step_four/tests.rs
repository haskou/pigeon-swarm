// SPDX-License-Identifier: AGPL-3.0-only
//! Step four of a linking (rule A9 of ADR 0025 section 2.8.4) with real signed
//! records, a real profile and real libsignal sessions; only the directory wire
//! is scripted. Each test names the rule it holds.

use std::time::Duration;

use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceStatus, VerifiedDeviceList},
};

use super::{
    StepFourError,
    listing::{Known, PublishContext, publish_listing},
};
use crate::linking::{
    GrantSender, LinkingError, PENDING_LINKING_TIMEOUT,
    existing::tests::scene::{Publish, Request, Scene, permanent_key},
    test_support::write_grant,
};
use crate::profile::own_records::MAX_LISTING_ATTEMPTS;

mod authorization;
mod offered;
mod standby;

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("device id")
}

fn verified(scene: &Scene, bytes: &[u8]) -> VerifiedDeviceList {
    VerifiedDeviceList::verify(bytes, scene.existing.doc.keys(), None).expect("a verified list")
}

fn own_key(scene: &Scene) -> DeviceAuthPublicKey {
    scene.existing.device_key.public_key().expect("public key")
}

/// A scene whose reply lists `key` and carries one grant for the public network.
async fn confirmed(key: &DeviceAuthPublicKey) -> Scene {
    let mut scene = Scene::linking(Vec::new()).await;
    let grants = [write_grant(b"public", scene.clock.as_ref())];
    scene.held_and_confirmed(key, &grants);
    scene
}

fn grants_held(scene: &Scene) -> usize {
    scene.profile.received_grants().expect("grants").len()
}

fn publishes(scene: &Scene) -> usize {
    scene.node.published().len()
}

#[tokio::test]
async fn device_list_v_plus_1_lists_exactly_the_reply_key_and_is_published_first() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    let linked = scene.apply().await.expect("applied").expect("linked");
    assert_eq!(linked.device_id(), device(2));
    assert_eq!(linked.list_version(), 2);
    assert_eq!(linked.device_key(), &key);
    let published = scene.node.published();
    let [bytes] = published.as_slice() else {
        panic!("exactly one list is published");
    };
    let list = verified(&scene, bytes);
    assert_eq!(list.version(), 2);
    assert_eq!(
        list.devices().active().len(),
        2,
        "the own key and the reply key"
    );
    assert_eq!(
        list.devices().status(&key),
        Some(DeviceStatus::Active(device(2)))
    );
    assert_eq!(
        list.devices().status(&own_key(&scene)),
        Some(DeviceStatus::Active(device(1)))
    );
    assert!(
        scene.device.pending().is_none(),
        "the pending state is wiped"
    );
}

#[tokio::test]
async fn the_grants_of_the_reply_are_stored_under_the_address_of_the_new_device_after_the_publication()
 {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    assert_eq!(grants_held(&scene), 0, "nothing is stored before step four");
    scene.apply().await.expect("applied").expect("linked");
    let held = scene.profile.received_grants().expect("grants");
    let account_id = scene.existing.account.account_id().expect("account id");
    let [stored] = held.as_slice() else {
        panic!("the one grant of the reply is stored");
    };
    assert_eq!(stored.sender(), &GrantSender::of_device(&account_id, &key));
    assert_eq!(stored.grant().network_id().as_bytes(), b"public");
    assert_eq!(publishes(&scene), 1);
}

#[tokio::test]
async fn a_publication_the_node_refuses_drops_the_grants_and_ends_the_linking() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    scene.node.script(&[Publish::Conflict]);
    let refused = scene.apply().await;
    assert!(matches!(refused, Err(StepFourError::DeviceListConflict)));
    assert_eq!(
        grants_held(&scene),
        0,
        "a failed publication leaves no grant"
    );
    assert!(scene.device.pending().is_none());
    assert_eq!(
        publishes(&scene),
        1,
        "a conflict the served list does not explain is not retried"
    );
}

/// Lists a sibling device signed at `versions`, each with the devices this
/// account already lists, for the node to serve after a `STALE` answer.
fn sibling_lists(scene: &Scene, versions: &[u64]) -> Vec<Vec<u8>> {
    let devices = scene.existing.verified_list.devices().clone();
    versions
        .iter()
        .map(|version| scene.existing.signed_list(*version, &devices))
        .collect()
}

#[tokio::test]
async fn a_stale_answer_signs_again_above_the_version_of_the_list_the_node_serves() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    scene.node.script(&[Publish::Stale(5)]);
    scene.node.serve_when_stale(sibling_lists(&scene, &[5]));
    let linked = scene.apply().await.expect("applied").expect("linked");
    assert_eq!(linked.list_version(), 6);
    let published = scene.node.published();
    assert_eq!(published.len(), 2);
    assert_eq!(verified(&scene, &published[0]).version(), 2);
    assert_eq!(verified(&scene, &published[1]).version(), 6);
    assert_eq!(grants_held(&scene), 1);
}

/// A list a sibling device signed at `version` that revokes `revoked` under
/// device id 2, on top of the devices this account already lists: the
/// revocation the node holds and the first list of this device lacked.
fn sibling_list_revoking(scene: &Scene, version: u64, revoked: &DeviceAuthPublicKey) -> Vec<u8> {
    let mut devices = scene.existing.verified_list.devices().clone();
    devices.add(device(2), *revoked).expect("added");
    devices.revoke(revoked).expect("revoked");
    scene.existing.signed_list(version, &devices)
}

#[tokio::test]
async fn a_conflict_with_a_newer_served_list_is_merged_and_the_key_is_listed_above_it() {
    // ADR 0014 section 2.4 and follow-up F6: the node holds a revocation the
    // list just sent lacked. It answers `CONFLICT`; the publisher fetches, merges
    // and publishes the next version, which still lists the key the user confirmed.
    let key = permanent_key();
    let hidden = permanent_key();
    let mut scene = confirmed(&key).await;
    scene.node.script(&[Publish::Conflict]);
    let sibling = sibling_list_revoking(&scene, 5, &hidden);
    scene.node.serve_when_stale(vec![sibling]);

    let linked = scene.apply().await.expect("applied").expect("linked");

    let published = scene.node.published();
    assert_eq!(published.len(), 2, "the refused list and the merge");
    assert_eq!(verified(&scene, &published[0]).version(), 2);
    let merged = verified(&scene, &published[1]);
    assert_eq!(merged.version(), 6, "above the list the node serves");
    assert_eq!(
        merged.devices().status(&hidden),
        Some(DeviceStatus::Revoked(device(2))),
        "the revocation of the served list is in the merge"
    );
    assert_eq!(
        merged.devices().status(&key),
        Some(DeviceStatus::Active(device(2))),
        "the key the user confirmed is listed, under the id the revocation freed"
    );
    assert_eq!(
        merged.devices().status(&own_key(&scene)),
        Some(DeviceStatus::Active(device(1)))
    );
    assert_eq!(linked.list_version(), 6);
    assert_eq!(grants_held(&scene), 1, "the grants follow the publication");
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_node_that_keeps_answering_conflict_ends_the_linking_after_a_few_lists() {
    let key = permanent_key();
    let hidden = permanent_key();
    let mut scene = confirmed(&key).await;
    scene
        .node
        .script(&[Publish::Conflict, Publish::Conflict, Publish::Conflict]);
    scene.node.serve_when_stale(
        [5, 6, 7]
            .map(|version| sibling_list_revoking(&scene, version, &hidden))
            .to_vec(),
    );

    let ended = scene.apply().await;

    assert!(matches!(ended, Err(StepFourError::VersionFloorNotReached)));
    assert_eq!(publishes(&scene), MAX_LISTING_ATTEMPTS);
    assert_eq!(grants_held(&scene), 0);
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_node_that_keeps_answering_stale_ends_the_linking_after_a_few_lists() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    scene
        .node
        .script(&[Publish::Stale(5), Publish::Stale(6), Publish::Stale(7)]);
    scene
        .node
        .serve_when_stale(sibling_lists(&scene, &[5, 6, 7]));
    let ended = scene.apply().await;
    assert!(matches!(ended, Err(StepFourError::VersionFloorNotReached)));
    assert_eq!(publishes(&scene), MAX_LISTING_ATTEMPTS);
    assert_eq!(grants_held(&scene), 0);
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_stale_version_the_served_list_does_not_have_signs_and_keeps_nothing_more() {
    // The `current` of a refusal is not signed (SL-PS697 HIGH): believed, it
    // would make this device sign a list at a version that locks the account.
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    scene.node.script(&[Publish::Stale(u64::MAX - 1)]);
    let ended = scene.apply().await;
    assert!(matches!(ended, Err(StepFourError::StaleNotConfirmed)));
    assert_eq!(publishes(&scene), 1, "no second list is signed or sent");
    assert_eq!(grants_held(&scene), 0);
    assert!(scene.device.pending().is_none());
    let account_id = scene.existing.account.account_id().expect("account id");
    let kept = scene
        .profile
        .published_records(&account_id)
        .expect("records")
        .expect("kept");
    assert_eq!(
        kept.device_list().version(),
        2,
        "only the first list, signed before the request, was kept"
    );
}

#[tokio::test]
async fn a_stale_answer_while_the_served_list_is_no_newer_than_the_floor_ends_the_linking() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    scene.node.script(&[Publish::Stale(1)]);
    let ended = scene.apply().await;
    assert!(matches!(ended, Err(StepFourError::StaleNotConfirmed)));
    assert_eq!(publishes(&scene), 1);
    assert_eq!(grants_held(&scene), 0);
}

#[tokio::test]
async fn a_publish_is_not_retried_once_the_deadline_has_passed() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    scene
        .node
        .advance_when_stale(&scene.monotonic, PENDING_LINKING_TIMEOUT);
    scene.node.script(&[Publish::Stale(5)]);
    scene.node.serve_when_stale(sibling_lists(&scene, &[5]));
    let ended = scene.apply().await;
    assert!(matches!(ended, Err(StepFourError::DeadlineOver)));
    assert_eq!(publishes(&scene), 1, "the second request never starts");
    assert_eq!(grants_held(&scene), 0);
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn no_publish_request_starts_at_the_deadline() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    let deadline = scene.device.pending().expect("pending").deadline();
    scene.monotonic.advance(PENDING_LINKING_TIMEOUT);
    let account_id = scene.existing.account.account_id().expect("account id");
    let context = PublishContext {
        account: &scene.existing.account,
        account_id: &account_id,
        keys: scene.existing.doc.keys(),
        profile: &scene.profile,
        identity_doc_bytes: &scene.existing.identity_doc,
        clock: scene.monotonic.as_ref(),
        deadline,
    };
    let known = Known {
        devices: scene.existing.verified_list.devices().clone(),
        version_floor: 1,
        offered_revoked: Vec::new(),
    };
    let refused = publish_listing(
        &mut scene.directory,
        &context,
        &super::OfferedListing::for_test(key),
        known,
    )
    .await;
    assert!(matches!(refused, Err(StepFourError::DeadlineOver)));
    assert_eq!(scene.node.requests(), Vec::<Request>::new());
}

#[tokio::test]
async fn an_answer_lost_after_the_node_stored_the_list_is_learned_by_a_fetch() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    scene.node.script(&[Publish::Lost { stored: true }]);
    let linked = scene.apply().await.expect("applied").expect("linked");
    assert_eq!(linked.device_id(), device(2));
    assert_eq!(
        grants_held(&scene),
        1,
        "the key is listed, so the grants are kept"
    );
    let requests = scene.node.requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0], Request::Fetch);
    assert!(matches!(requests[1], Request::Publish(_)));
    assert_eq!(
        requests[2],
        Request::Fetch,
        "the result is read from the list"
    );
}

#[tokio::test]
async fn an_answer_lost_when_the_node_stored_nothing_drops_the_grants_without_a_second_request() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    scene.node.script(&[Publish::Lost { stored: false }]);
    let ended = scene.apply().await;
    assert!(matches!(ended, Err(StepFourError::OutcomeUnknown)));
    assert_eq!(publishes(&scene), 1, "an unknown outcome is not sent again");
    assert_eq!(scene.node.requests().last(), Some(&Request::Fetch));
    assert_eq!(grants_held(&scene), 0);
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_list_that_cannot_be_fetched_after_an_unknown_outcome_drops_the_grants() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    scene.node.fail_fetches_after(1);
    scene.node.script(&[Publish::Lost { stored: true }]);
    let ended = scene.apply().await;
    assert!(matches!(ended, Err(StepFourError::OutcomeUnknown)));
    assert_eq!(
        grants_held(&scene),
        0,
        "fail closed when the result is not learned"
    );
}

#[tokio::test]
async fn a_request_without_an_answer_at_the_deadline_is_resolved_by_a_fetch_before_the_grants_go() {
    for (stored, linked) in [(true, true), (false, false)] {
        let key = permanent_key();
        let mut scene = confirmed(&key).await;
        scene.monotonic.advance(
            PENDING_LINKING_TIMEOUT
                .checked_sub(Duration::from_millis(50))
                .expect("longer than 50 ms"),
        );
        scene.node.script(&[Publish::Hang { stored }]);
        // The outer limit makes a request that is not bounded by the deadline
        // fail this test in seconds and not hang it for the whole window.
        let result = tokio::time::timeout(Duration::from_secs(10), scene.apply())
            .await
            .expect("the request was bounded by the deadline");
        assert_eq!(result.is_ok(), linked, "stored: {stored}");
        assert_eq!(grants_held(&scene), usize::from(linked));
        assert_eq!(publishes(&scene), 1, "the request is not repeated");
        assert_eq!(
            scene.node.requests().last(),
            Some(&Request::Fetch),
            "the list is fetched after the deadline to learn the result"
        );
    }
}

#[tokio::test]
async fn the_reply_is_checked_against_the_list_fetched_now_and_not_a_cached_one() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    let mut devices = scene.existing.verified_list.devices().clone();
    devices.add(device(2), key).expect("added");
    scene.node.serve(scene.existing.signed_list(2, &devices));
    let refused = scene.apply().await;
    assert!(matches!(
        refused,
        Err(StepFourError::Reply(LinkingError::ReplyKeyKnown))
    ));
    assert_eq!(publishes(&scene), 0);
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_revocation_the_node_hides_is_not_lost_from_the_new_list() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    let sibling = permanent_key();
    let mut held = scene.existing.verified_list.devices().clone();
    held.add(device(2), sibling).expect("added");
    held.revoke(&sibling).expect("revoked");
    let held_list = scene.existing.signed_list(2, &held);
    let held_verified = verified(&scene, &held_list);
    let linked = scene
        .device
        .apply_reply(super::StepFour {
            directory: &mut scene.directory,
            profile: &scene.profile,
            account: &scene.existing.account,
            identity_doc: &scene.existing.doc,
            identity_doc_bytes: &scene.existing.identity_doc,
            held_device_list: &held_verified,
        })
        .await
        .expect("applied")
        .expect("linked");
    let list = verified(&scene, &scene.node.published()[0]);
    assert_eq!(
        list.devices().status(&sibling),
        Some(DeviceStatus::Revoked(device(2)))
    );
    assert_eq!(list.version(), 3);
    assert_eq!(
        linked.device_id(),
        device(2),
        "the id of a revoked key is free again (ADR 0011 section 2.6 point 2)"
    );
}

#[tokio::test]
async fn without_a_held_and_confirmed_reply_nothing_is_consumed() {
    let mut scene = Scene::linking(Vec::new()).await;
    assert!(scene.apply().await.expect("applied").is_none());
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    scene.device.handle_reply_blob(&blob).expect("held");
    assert!(
        scene.apply().await.expect("applied").is_none(),
        "a held reply waits for the local confirmation (A6)"
    );
    assert_eq!(scene.node.requests(), Vec::<Request>::new());
    assert!(scene.device.pending().expect("pending").holds_reply());
}

#[tokio::test]
async fn a_list_that_cannot_be_fetched_keeps_the_pending_linking_and_the_held_reply() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    scene.node.fail_fetches_after(0);
    let failed = scene.apply().await;
    assert!(matches!(failed, Err(StepFourError::Fetch(_))));
    assert!(scene.device.pending().expect("pending").holds_reply());
    assert_eq!(publishes(&scene), 0);
}

#[tokio::test]
async fn the_grants_that_did_not_fit_the_provisioning_come_back_in_order() {
    // 64 networks, one of them `public`, the network of the reply's grant.
    let mut listed = crate::linking::test_support::full_account_networks();
    listed[0] = b"public".to_vec();
    let grants = crate::linking::test_support::early_grants(
        700,
        &listed,
        crate::linking::test_support::manual_clock().as_ref(),
    );
    let mut scene = Scene::linking_listing(&listed, grants).await;
    assert!(scene.receipt.grants_pending > 0);
    let waiting: Vec<(GrantSender, Vec<u8>)> = scene
        .device
        .pending()
        .expect("pending")
        .overflow_grants()
        .iter()
        .map(|carried| {
            (
                *carried.sender(),
                carried.grant().network_id().as_bytes().to_vec(),
            )
        })
        .collect();
    let key = permanent_key();
    let reply_grants = [write_grant(b"public", scene.clock.as_ref())];
    scene.held_and_confirmed(&key, &reply_grants);
    let mut linked = scene.apply().await.expect("applied").expect("linked");
    let returned: Vec<(GrantSender, Vec<u8>)> = linked
        .take_overflow()
        .iter()
        .map(|carried| {
            (
                *carried.sender(),
                carried.grant().network_id().as_bytes().to_vec(),
            )
        })
        .collect();
    assert_eq!(returned.len(), scene.receipt.grants_pending);
    assert_eq!(returned, waiting);
    assert!(
        linked.take_overflow().is_empty(),
        "taking leaves none behind"
    );
}
