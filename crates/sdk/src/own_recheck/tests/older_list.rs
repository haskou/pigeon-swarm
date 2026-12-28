// SPDX-License-Identifier: AGPL-3.0-only
//! A network that serves a list from before a revocation although none waits for one, for example
//! because its owner added an old member file (ADR 0025 section 10, "An older list in a network
//! that does not wait"). The lists are really signed; the node is a double that keeps the list it
//! is sent.

use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_proto::directory::ErrorCode;

use crate::{
    error::SdkError,
    linking::{ListNode, Publish, Request},
    own_recheck::check_at,
    profile::{
        UnreachedReason,
        own_observation::tests::{Scene, device, key_larger_than, new_key},
        revocation_reach::tests::{Networks, PRIVATE, PUBLIC, TwoNetworks, all_wait, net, waiting},
    },
};

/// The check of the own list in the private network, whose node is `node`.
async fn check(scene: &Scene, node: &ListNode) -> Result<(), SdkError> {
    let (account_id, keys) = (scene.account_id(), scene.keys());
    let (networks, network) = (Networks::of(&[(PRIVATE, node)]), net(PRIVATE));
    let profile = &scene.profile;
    check_at(profile, &networks, &network, "node", &account_id, &keys).await
}

/// `scene` keeps `list`, and the node of every network of the account showed it.
fn keep_and_show(scene: &Scene, list: &[u8]) {
    scene.keep_plain(list).unwrap();
    for network in [PRIVATE, PUBLIC] {
        let network = net(network);
        let profile = &scene.profile;
        profile.note_list_served(network.as_proto(), list, &scene.keys());
    }
    assert_eq!(waiting(scene), [], "no network waits");
}

/// An account whose kept list revokes the second device, which every network has shown.
fn revoked_everywhere() -> TwoNetworks {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let revoking = scene.list(3, &account.devices_without(&[account.second]));
    keep_and_show(scene, &revoking);
    account
}

#[tokio::test]
async fn a_network_that_serves_the_list_from_before_a_revocation_gets_the_kept_one_once() {
    let account = revoked_everywhere();
    let kept = account.kept();
    let node = ListNode::serving(account.list.clone());

    check(&account.scene, &node).await.unwrap();

    assert_eq!(
        node.requests(),
        [Request::Fetch, Request::Publish(kept.clone())],
        "the kept bytes, once"
    );
    assert_eq!(account.kept(), kept, "nothing was signed");
    assert_eq!(account.waiting(), [], "the node took the list");

    check(&account.scene, &node).await.unwrap();
    assert_eq!(node.published().len(), 1, "it is not sent again");
}

#[tokio::test]
async fn a_network_that_does_not_take_the_list_waits_for_it_also_after_a_restart() {
    let account = revoked_everywhere();
    let node = ListNode::serving(account.list.clone());
    node.script(&[Publish::Refuse(ErrorCode::Invalid)]);

    check(&account.scene, &node).await.unwrap();

    let named = all_wait(&[PRIVATE], UnreachedReason::NextCheck);
    assert_eq!(account.waiting(), named, "only the network that was asked");
    let scene = account.scene.restart();
    assert_eq!(waiting(&scene), named);
    check(&scene, &node).await.unwrap();
    assert_eq!(node.published().len(), 2, "one send in each check");
    assert_eq!(waiting(&scene), []);
}

#[tokio::test]
async fn a_node_that_takes_the_list_and_serves_the_old_one_gets_it_once_in_each_check() {
    let account = revoked_everywhere();
    let node = ListNode::serving(account.list.clone());
    node.serve_after_publish(vec![account.list.clone(); 2]);

    for checks in 1..=2 {
        check(&account.scene, &node).await.unwrap();
        assert_eq!(node.published().len(), checks);
    }
}

/// A holder of the seed, or another device, signed a list that does not say the revocation: the
/// node keeps it, and only a new signature reaches the network.
#[tokio::test]
async fn a_newer_list_and_another_one_of_the_same_version_leave_the_password_to_ask() {
    for (version, refusal) in [(5, Publish::Stale(5)), (3, Publish::Conflict)] {
        let account = revoked_everywhere();
        let kept = account.kept();
        let node = ListNode::serving(account.scene.list(version, &account.devices));
        node.script(&[refusal]);

        check(&account.scene, &node).await.unwrap();

        assert_eq!(
            node.published(),
            std::slice::from_ref(&kept),
            "version {version}"
        );
        let password = all_wait(&[PRIVATE], UnreachedReason::Password);
        assert_eq!(account.waiting(), password, "version {version}");
        assert_eq!(account.kept(), kept, "version {version}");
    }
}

#[tokio::test]
async fn a_list_that_only_lacks_an_added_device_is_left_as_it_is() {
    let mut account = TwoNetworks::new();
    account.devices.add(device(4), new_key()).unwrap();
    let longer = account.scene.list(3, &account.devices);
    keep_and_show(&account.scene, &longer);
    let node = ListNode::serving(account.list.clone());

    check(&account.scene, &node).await.unwrap();

    assert_eq!(node.requests(), [Request::Fetch]);
    assert_eq!(account.waiting(), []);
}

#[tokio::test]
async fn a_served_list_that_does_not_verify_puts_no_network_into_the_record() {
    let account = revoked_everywhere();
    let mut damaged = account.list.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let node = ListNode::serving(damaged);

    check(&account.scene, &node).await.unwrap();

    assert_eq!(node.requests(), [Request::Fetch]);
    assert_eq!(account.waiting(), []);
}

/// The served list says what the kept one says and lacks a revocation that this device learned
/// from a list it did not adopt: the kept bytes tell the node nothing.
#[tokio::test]
async fn a_list_that_lacks_a_revocation_the_kept_one_lacks_too_waits_for_the_password() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let revoking = scene.list(3, &account.devices_without(&[account.second]));
    scene.receive(&revoking).unwrap();
    for network in [PRIVATE, PUBLIC] {
        let network = net(network);
        let profile = &scene.profile;
        profile.note_list_served(network.as_proto(), &revoking, &scene.keys());
    }
    assert_eq!(account.waiting(), []);
    let node = ListNode::serving(account.list.clone());

    check(scene, &node).await.unwrap();

    assert_eq!(node.requests(), [Request::Fetch]);
    let password = all_wait(&[PRIVATE], UnreachedReason::Password);
    assert_eq!(account.waiting(), password);
}

#[tokio::test]
async fn a_list_with_a_key_of_an_unfinished_linking_stays_here_and_the_network_is_named() {
    let mut account = revoked_everywhere();
    account.devices = account.devices_without(&[account.second]);
    account.keep_an_offered_key(4);
    let node = ListNode::serving(account.list.clone());

    check(&account.scene, &node).await.unwrap();

    assert_eq!(node.requests(), [Request::Fetch]);
    let password = all_wait(&[PRIVATE], UnreachedReason::Password);
    assert_eq!(account.waiting(), password);
}

#[tokio::test]
async fn a_standby_device_names_the_network_and_sends_nothing() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let mut holder = DeviceSet::new();
    let larger = key_larger_than(&scene.own_key());
    holder.add(scene.own_id(), larger).unwrap();
    let devices = account.devices_without(&[account.second]);
    let standby = scene.list(3, &devices.merge(&holder).unwrap());
    keep_and_show(scene, &standby);
    let node = ListNode::serving(account.list.clone());

    check(scene, &node).await.unwrap();

    assert_eq!(node.requests(), [Request::Fetch]);
    let named = all_wait(&[PRIVATE], UnreachedReason::AnotherDevice);
    assert_eq!(account.waiting(), named);
}

/// The served list removes this device and lacks the other revocation: from then on no network
/// waits for this device.
#[tokio::test]
async fn a_device_that_the_older_list_removes_names_no_network() {
    let account = revoked_everywhere();
    let scene = &account.scene;
    let removed = scene.list(2, &account.devices_without(&[scene.own_key()]));
    let node = ListNode::serving(removed);

    check(scene, &node).await.unwrap();

    assert_eq!(node.requests(), [Request::Fetch]);
    assert_eq!(account.waiting(), []);
}
