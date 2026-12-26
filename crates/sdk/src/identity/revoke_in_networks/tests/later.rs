// SPDX-License-Identifier: AGPL-3.0-only
//! After the call: the check of the own list in a network that did not take the revocation sends
//! the kept list there, also from a profile that was closed, or that was restored from a backup.

use super::*;
use crate::{
    directory::DirectoryClient, own_recheck::check_at, profile::own_observation::tests::Scene,
};

/// The check of the own list in `network`, as the re-check makes it.
async fn check(scene: &Scene, networks: &Networks, network: &str) -> Result<(), SdkError> {
    let (account_id, keys) = (scene.account_id(), scene.keys());
    let (profile, network) = (&scene.profile, net(network));
    check_at(profile, networks, &network, "node", &account_id, &keys).await
}

/// An account that revoked its second device while the node of the private network was down, and
/// the two nodes.
async fn revoked_with_the_private_network_down() -> (TwoNetworks, Networks, ListNode, ListNode) {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    let networks = Networks::of(&[(PUBLIC, &public)]);
    revoke(&account, &networks).await.unwrap();
    assert_eq!(public.published().len(), 1);
    (account, networks, private, public)
}

#[tokio::test]
async fn a_network_that_was_down_gets_the_list_after_a_restart() {
    let (account, networks, private, public) = revoked_with_the_private_network_down().await;
    let kept = account.kept();
    let scene = account.scene.restart();
    let unreached = all_wait(&[PRIVATE], UnreachedReason::NextCheck);
    assert_eq!(waiting(&scene), unreached);

    assert!(check(&scene, &networks, PRIVATE).await.is_err());
    assert_eq!(waiting(&scene), unreached, "still down");
    networks.up(PRIVATE, &private);
    networks.dialled();
    check(&scene, &networks, PRIVATE).await.unwrap();

    assert_eq!(
        private.requests(),
        [Request::Fetch, Request::Publish(kept.clone())],
        "the kept bytes, over the connection of the fetch"
    );
    assert_eq!(networks.dialled(), [PRIVATE]);
    assert_eq!(kept_list(&scene), kept, "nothing was signed");
    assert_eq!(waiting(&scene), []);

    check(&scene, &networks, PRIVATE).await.unwrap();
    check(&scene, &networks, PUBLIC).await.unwrap();
    assert_eq!(private.published().len(), 1, "it is not sent again");
    assert_eq!(public.published().len(), 1);
}

#[tokio::test]
async fn a_check_sends_the_list_to_a_node_that_holds_none() {
    let (account, networks, _, _) = revoked_with_the_private_network_down().await;
    let empty = ListNode::without_a_list();
    networks.up(PRIVATE, &empty);

    check(&account.scene, &networks, PRIVATE).await.unwrap();

    assert_eq!(empty.published(), [account.kept()]);
    assert_eq!(account.waiting(), []);
}

/// Only a network that waits for a revocation gets the list from a check.
#[tokio::test]
async fn a_check_of_a_network_that_does_not_wait_sends_nothing() {
    let account = TwoNetworks::new();
    let empty = ListNode::without_a_list();
    let networks = Networks::of(&[(PRIVATE, &empty)]);

    let missing = check(&account.scene, &networks, PRIVATE).await;

    assert!(matches!(missing, Err(SdkError::Transport(_))));
    assert_eq!(empty.requests(), [Request::Fetch]);
}

/// With a damaged record every network counts as waiting, and what its node serves decides alone.
#[tokio::test]
async fn a_check_of_a_node_that_serves_the_kept_list_sends_nothing() {
    let account = TwoNetworks::new();
    account.damage_the_record();
    let node = ListNode::serving(account.kept());
    let networks = Networks::of(&[(PRIVATE, &node)]);

    check(&account.scene, &networks, PRIVATE).await.unwrap();

    assert_eq!(node.requests(), [Request::Fetch]);
}

#[tokio::test]
async fn a_check_ends_the_wait_without_a_send_when_another_device_told_the_network() {
    let (account, networks, private, _) = revoked_with_the_private_network_down().await;
    let ahead = account.devices_without(&[account.second]);
    private.serve(account.scene.list(5, &ahead));
    networks.up(PRIVATE, &private);

    check(&account.scene, &networks, PRIVATE).await.unwrap();

    assert_eq!(private.requests(), [Request::Fetch]);
    assert_eq!(account.waiting(), []);
}

#[tokio::test]
async fn a_check_whose_send_fails_still_did_its_work() {
    let (account, networks, private, _) = revoked_with_the_private_network_down().await;
    private.script(&[Publish::Lost { stored: false }, Publish::Stale(9)]);
    networks.up(PRIVATE, &private);

    check(&account.scene, &networks, PRIVATE).await.unwrap();
    let next = all_wait(&[PRIVATE], UnreachedReason::NextCheck);
    assert_eq!(account.waiting(), next);
    check(&account.scene, &networks, PRIVATE).await.unwrap();
    let password = all_wait(&[PRIVATE], UnreachedReason::Password);
    assert_eq!(account.waiting(), password);
    assert_eq!(private.published().len(), 2, "one send in each check");
}

/// The gated reconcile over a connection of one network ends the wait of that network alone: when
/// its node takes the list, and when it serves one that says the revocation already.
#[tokio::test]
async fn a_reconcile_ends_the_wait_of_the_network_of_its_node_alone() {
    for another_device_told_it in [false, true] {
        let account = TwoNetworks::new();
        let (private, public) = both_serving(&account);
        for node in [&private, &public] {
            node.script(&[Publish::Refuse(ErrorCode::Invalid)]);
        }
        let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);
        assert!(revoke(&account, &networks).await.is_err());
        assert_eq!(account.waiting().len(), 2);
        if another_device_told_it {
            private.serve(account.kept());
        }
        let profile = &account.scene.profile;
        let entry = profile.network_entry(&net(PRIVATE)).unwrap();
        let mut directory = DirectoryClient::connect(&networks, entry, "node")
            .await
            .unwrap();

        let reconciled = profile
            .reconcile_device_list(account.authorization(), &mut directory, &[])
            .await
            .unwrap();

        assert_eq!(reconciled.published, !another_device_told_it);
        let left = all_wait(&[PUBLIC], UnreachedReason::NextCheck);
        assert_eq!(account.waiting(), left);
    }
}

/// A backup from before the revocation names no network. The first network that serves the
/// revocation teaches it, and every other network waits for it from then on.
#[tokio::test]
async fn a_restored_profile_learns_the_revocation_and_tells_the_others() {
    let account = TwoNetworks::new();
    let backup = account.scene.backup();
    let (private, public) = both_serving(&account);
    let networks = Networks::of(&[(PUBLIC, &public)]);
    revoke(&account, &networks).await.unwrap();
    let revoking = account.kept();

    let scene = account.scene.restored(&backup);
    assert_eq!(kept_list(&scene), account.list);
    assert_eq!(waiting(&scene), []);
    check(&scene, &networks, PUBLIC).await.unwrap();
    let unreached = all_wait(&[PRIVATE], UnreachedReason::NextCheck);
    assert_eq!(waiting(&scene), unreached);
    networks.up(PRIVATE, &private);
    check(&scene, &networks, PRIVATE).await.unwrap();

    assert_eq!(private.published(), [revoking]);
    assert_eq!(waiting(&scene), []);
}

#[tokio::test]
async fn a_device_that_was_removed_meanwhile_sends_nothing() {
    let (account, networks, private, _) = revoked_with_the_private_network_down().await;
    let scene = &account.scene;
    // Another device removed this one, and knows nothing of the first revocation.
    private.serve(scene.list(5, &account.devices_without(&[scene.own_key()])));
    networks.up(PRIVATE, &private);

    check(scene, &networks, PRIVATE).await.unwrap();

    assert_eq!(private.requests(), [Request::Fetch]);
    assert_eq!(account.waiting(), []);
    let refused = check(scene, &networks, PRIVATE).await;
    assert!(matches!(refused, Err(SdkError::OwnDeviceRemoved)));
    assert_eq!(private.requests().len(), 1, "not even a connection");
}
