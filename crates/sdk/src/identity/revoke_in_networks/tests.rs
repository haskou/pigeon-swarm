// SPDX-License-Identifier: AGPL-3.0-only
//! A revocation in every network of the account: a real profile, lists really signed, and a double
//! for the node of each network that keeps the list it is sent. `later` holds what happens after
//! the call, up to the check that reaches a network that was down.

use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_proto::{directory::ErrorCode, identity_records::MAX_DEVICE_ENTRIES};

use crate::{
    error::SdkError,
    identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey,
    linking::{ListNode, Publish, Request},
    own_recheck::NetworkNodes,
    profile::{
        UnreachedReason,
        own_exit::OwnExitError,
        own_observation::tests::{device, key_larger_than, new_key},
        revocation_reach::tests::{
            Networks, PRIVATE, PUBLIC, TwoNetworks, all_wait, devices_of, kept_list, net, waiting,
        },
    },
    revocation::{RevocationError, RevocationReach},
};

mod account_doc;
mod later;

/// One node in each of `networks`.
fn a_node_in(networks: &[&str]) -> Vec<NetworkNodes> {
    let nodes = |network: &&str| NetworkNodes::new(net(network), vec!["node".to_owned()]);
    networks.iter().map(nodes).collect()
}

/// The revocation of the second device in both networks.
async fn revoke(
    account: &TwoNetworks,
    networks: &Networks,
) -> Result<RevocationReach, RevocationError> {
    let key = SdkDeviceAuthPublicKey::from_crypto(account.second);
    // Not in the order of the networks, which the call sorts.
    let nodes = a_node_in(&[PUBLIC, PRIVATE]);
    let profile = &account.scene.profile;
    profile
        .revoke_device_in_networks(account.authorization(), networks, &nodes, &key)
        .await
}

async fn revoke_own_key(
    account: &TwoNetworks,
    networks: &Networks,
) -> Result<RevocationReach, OwnExitError> {
    let nodes = a_node_in(&[PUBLIC, PRIVATE]);
    let profile = &account.scene.profile;
    profile
        .revoke_own_key_in_networks(account.authorization(), networks, &nodes)
        .await
}

/// Two nodes that serve the kept list of `account`; the public one serves its document too.
fn both_serving(account: &TwoNetworks) -> (ListNode, ListNode) {
    let node = || ListNode::serving(account.list.clone());
    let public = node();
    public.serve_doc(account.scene.kept_doc());
    (node(), public)
}

#[tokio::test]
async fn one_signed_list_reaches_every_network() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let reach = revoke(&account, &networks).await.unwrap();

    assert_eq!(reach.revoked.version, 3);
    assert!(reach.revoked.published);
    assert_eq!(reach.unreached, []);
    assert_eq!(account.waiting(), []);
    let kept = account.kept();
    let revoked = devices_of(&account.scene, &kept);
    assert!(revoked.revoked().contains(&account.second));
    assert_eq!(private.published(), std::slice::from_ref(&kept));
    assert_eq!(public.published(), [kept]);
    assert!(reach.networks_checked);
    assert_eq!(public.docs_published(), Vec::<Vec<u8>>::new());
    assert_eq!(
        networks.dialled(),
        [PUBLIC, PRIVATE, PUBLIC, PUBLIC],
        "the document, each list in ascending order, the send"
    );
}

#[tokio::test]
async fn a_network_that_is_down_is_named_and_dialled_once() {
    let account = TwoNetworks::new();
    let (_, public) = both_serving(&account);
    let networks = Networks::of(&[(PUBLIC, &public)]);

    let reach = revoke(&account, &networks).await.unwrap();

    let private = all_wait(&[PRIVATE], UnreachedReason::NextCheck);
    assert_eq!(reach.unreached, private);
    assert_eq!(account.waiting(), private);
    assert_eq!(public.published(), [account.kept()]);
    assert_eq!(networks.dialled(), [PUBLIC, PRIVATE, PUBLIC]);
}

#[tokio::test]
async fn a_network_with_no_known_node_is_named() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);
    let key = SdkDeviceAuthPublicKey::from_crypto(account.second);
    // A node of a network that the account is not in is not asked.
    let nodes = a_node_in(&[PUBLIC, "other"]);

    let reach = account
        .scene
        .profile
        .revoke_device_in_networks(account.authorization(), &networks, &nodes, &key)
        .await
        .unwrap();

    let unreached = all_wait(&[PRIVATE], UnreachedReason::NextCheck);
    assert_eq!(reach.unreached, unreached);
    assert_eq!(networks.dialled(), [PUBLIC, PUBLIC]);
}

/// A node that never held a list of the account gets the first one, and cannot be the one whose
/// list the new one is built from.
#[tokio::test]
async fn a_network_whose_node_holds_no_list_gets_the_kept_one() {
    let account = TwoNetworks::new();
    let (_, public) = both_serving(&account);
    let private = ListNode::without_a_list();
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let reach = revoke(&account, &networks).await.unwrap();

    assert_eq!(reach.unreached, []);
    assert_eq!(private.published(), [account.kept()]);
    assert_eq!(public.published(), [account.kept()]);
}

#[tokio::test]
async fn the_new_list_is_above_the_list_of_every_network() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    let ahead = account.scene.list(7, &account.devices);
    public.serve(ahead);
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let reach = revoke(&account, &networks).await.unwrap();

    assert_eq!(reach.revoked.version, 8);
    assert_eq!(reach.unreached, []);
    assert_eq!(private.published().len(), 1, "signed once");
    assert_eq!(public.published(), private.published());
}

/// The first network shows the key revoked already, by another device: the list is signed over the
/// connection of the network that does not.
#[tokio::test]
async fn a_revocation_that_one_network_shows_already_is_signed_for_the_other() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    let revoking = account.devices_without(&[account.second]);
    private.serve(account.scene.list(3, &revoking));
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let reach = revoke(&account, &networks).await.unwrap();

    assert_eq!(reach.unreached, []);
    assert_eq!(reach.revoked.version, 4);
    assert_eq!(public.published(), [account.kept()]);
    assert_eq!(networks.dialled()[..3], [PUBLIC, PRIVATE, PUBLIC]);
}

/// One network serves a list so full that it cannot be joined with the kept one: the revoking list
/// is signed without it and reaches the other network.
#[tokio::test]
async fn a_network_whose_list_cannot_be_joined_does_not_stop_the_others() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    let mut full = DeviceSet::new();
    full.add(account.scene.own_id(), account.scene.own_key())
        .unwrap();
    // Several keys at one id come only from a join, so the keys go in as sets of up to 120.
    let new_keys: Vec<_> = (1..MAX_DEVICE_ENTRIES).map(|_| new_key()).collect();
    for keys in new_keys.chunks(120) {
        let mut part = DeviceSet::new();
        for (id, key) in (5..=127).zip(keys) {
            part.add(device(id), *key).unwrap();
        }
        full = full.merge(&part).unwrap();
    }
    private.serve(account.scene.list(3, &full));
    // As a node answers that holds another list of the version that is sent.
    private.script(&[Publish::Conflict]);
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let reach = revoke(&account, &networks).await.unwrap();

    assert_eq!(public.published(), [account.kept()]);
    let private = all_wait(&[PRIVATE], UnreachedReason::Password);
    assert_eq!(reach.unreached, private);
}

/// A record that does not decode names no network, so every one counts as waiting and is sent to.
#[tokio::test]
async fn a_damaged_record_names_every_network_and_stops_no_send() {
    let account = TwoNetworks::new();
    account.damage_the_record();
    let (private, public) = both_serving(&account);
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let reach = revoke(&account, &networks).await.unwrap();

    let both = all_wait(&[PRIVATE, PUBLIC], UnreachedReason::NextCheck);
    assert_eq!(reach.unreached, both);
    let kept = account.kept();
    assert_eq!(private.published(), std::slice::from_ref(&kept));
    assert_eq!(public.published(), [kept]);
}

#[tokio::test]
async fn nothing_is_signed_when_no_network_answers() {
    let account = TwoNetworks::new();

    let refused = revoke(&account, &Networks::default()).await;

    assert!(matches!(
        refused,
        Err(RevocationError::Sdk(SdkError::Transport(_)))
    ));
    assert_eq!(account.kept(), account.list);
    assert_eq!(account.waiting(), []);
}

#[tokio::test]
async fn nothing_is_signed_without_a_node_or_without_a_served_list() {
    let account = TwoNetworks::new();
    let profile = &account.scene.profile;
    let key = SdkDeviceAuthPublicKey::from_crypto(account.second);
    let no_node = profile
        .revoke_device_in_networks(account.authorization(), &Networks::default(), &[], &key)
        .await;
    assert!(matches!(
        no_node,
        Err(RevocationError::Sdk(SdkError::NoNodeAddress))
    ));

    let empty = ListNode::without_a_list();
    let no_list = revoke(&account, &Networks::of(&[(PUBLIC, &empty)])).await;
    assert!(matches!(no_list, Err(RevocationError::Sdk(_))));

    assert_eq!(empty.published(), Vec::<Vec<u8>>::new());
    assert_eq!(account.kept(), account.list);
}

#[tokio::test]
async fn a_node_that_refuses_the_new_list_does_not_stop_the_other_networks() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    private.script(&[Publish::Refuse(ErrorCode::Invalid)]);
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let reach = revoke(&account, &networks).await.unwrap();

    assert_eq!(reach.revoked.version, 3);
    assert!(reach.revoked.published);
    let unreached = all_wait(&[PRIVATE], UnreachedReason::NextCheck);
    assert_eq!(reach.unreached, unreached);
    assert_eq!(public.published(), [account.kept()]);
}

#[tokio::test]
async fn a_revocation_that_no_network_took_is_an_error_that_says_it_is_kept() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    for node in [&private, &public] {
        node.script(&[Publish::Refuse(ErrorCode::Invalid)]);
    }
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let failed = revoke(&account, &networks).await;

    assert!(matches!(failed, Err(error) if error.kept()));
    let both = all_wait(&[PRIVATE, PUBLIC], UnreachedReason::NextCheck);
    assert_eq!(account.waiting(), both);
}

#[tokio::test]
async fn a_revocation_that_the_only_network_refused_is_an_error_too() {
    let account = TwoNetworks::only_public();
    let public = ListNode::serving(account.list.clone());
    public.script(&[Publish::Refuse(ErrorCode::Invalid)]);

    let failed = revoke(&account, &Networks::of(&[(PUBLIC, &public)])).await;

    assert!(matches!(failed, Err(error) if error.kept()));
}

/// The networks answered, and the list could not be signed: nothing is kept, so it is no
/// revocation and no network is told anything.
#[tokio::test]
async fn a_key_of_no_device_of_the_account_is_refused_and_nothing_is_sent() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);
    let nodes = a_node_in(&[PRIVATE, PUBLIC]);
    let unknown = SdkDeviceAuthPublicKey::from_crypto(new_key());

    let profile = &account.scene.profile;
    let refused = profile
        .revoke_device_in_networks(account.authorization(), &networks, &nodes, &unknown)
        .await;

    assert!(matches!(refused, Err(error) if !error.kept()));
    assert_eq!(account.kept(), account.list);
    for node in [&private, &public] {
        assert_eq!(node.requests(), [Request::Fetch]);
    }
}

/// Another device revoked the key and told every network: that is the answer, and nothing is sent.
#[tokio::test]
async fn a_revocation_that_every_network_shows_already_is_done() {
    let account = TwoNetworks::new();
    let revoking = account.devices_without(&[account.second]);
    let list = account.scene.list(3, &revoking);
    let (private, public) = (ListNode::serving(list.clone()), ListNode::serving(list));
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let reach = revoke(&account, &networks).await.unwrap();

    assert_eq!((reach.revoked.version, reach.revoked.published), (3, false));
    assert_eq!(reach.unreached, []);
    for node in [&private, &public] {
        assert_eq!(node.published(), Vec::<Vec<u8>>::new());
    }
}

#[tokio::test]
async fn a_device_that_leaves_tells_every_network_before_it_falls_silent() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let reach = revoke_own_key(&account, &networks).await.unwrap();

    assert_eq!(reach.unreached, []);
    let kept = account.kept();
    let revoked = devices_of(&account.scene, &kept);
    assert!(revoked.revoked().contains(&account.scene.own_key()));
    assert_eq!(private.published(), std::slice::from_ref(&kept));
    assert_eq!(public.published(), [kept]);
}

#[tokio::test]
async fn a_device_that_leaves_names_the_networks_that_another_device_must_tell() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    public.script(&[Publish::Refuse(ErrorCode::Invalid)]);
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let reach = revoke_own_key(&account, &networks).await.unwrap();

    let unreached = all_wait(&[PUBLIC], UnreachedReason::AnotherDevice);
    assert_eq!(reach.unreached, unreached);
    assert_eq!(account.waiting(), [], "this device sends nothing any more");
}

#[tokio::test]
async fn a_device_that_leaves_goes_on_after_the_first_network_refused() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    private.script(&[Publish::Refuse(ErrorCode::Invalid)]);
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let reach = revoke_own_key(&account, &networks).await.unwrap();

    let unreached = all_wait(&[PRIVATE], UnreachedReason::AnotherDevice);
    assert_eq!(reach.unreached, unreached);
    assert_eq!(reach.revoked.version, 3);
    assert_eq!(public.published(), [account.kept()]);
}

#[tokio::test]
async fn a_device_that_leaves_and_reached_no_network_says_the_list_is_kept() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    for node in [&private, &public] {
        node.script(&[Publish::Refuse(ErrorCode::Invalid)]);
    }
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let failed = revoke_own_key(&account, &networks).await;
    assert!(matches!(failed, Err(error) if error.kept()));

    let nobody = TwoNetworks::new();
    let refused = revoke_own_key(&nobody, &Networks::default()).await;
    assert!(matches!(refused, Err(OwnExitError::Refused(_))));
}
