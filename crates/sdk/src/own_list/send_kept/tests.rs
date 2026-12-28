// SPDX-License-Identifier: AGPL-3.0-only
//! When the kept list is sent again and when it stays on the device. The records are really
//! signed; the node is a double that keeps the list it is sent.

use std::{sync::Arc, time::Duration};

use pigeon_crypto::{clock::timeout, identity_records::device_list::DeviceSet};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode};

use tokio::sync::Notify;

use super::send_kept_list;
use crate::{
    directory::{DirectoryClient, ViaClient},
    error::{SdkError, TransportError},
    linking::{ListNode, Publish},
    port::{DirectoryConnector, DirectoryNode, NetworkEntry},
    profile::{
        UnreachedReason,
        own_observation::tests::{Scene, key_larger_than},
        revocation_reach::tests::{Networks, PRIVATE, PUBLIC, TwoNetworks, all_wait},
    },
};

/// An account whose kept list revokes its second device, which no network has shown yet.
fn with_a_revocation() -> TwoNetworks {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let revoking = scene.list(3, &account.devices_without(&[account.second]));
    scene
        .profile
        .observe_served_own_list(&scene.account_id(), &scene.keys(), &revoking)
        .unwrap();
    assert_eq!(account.kept(), revoking);
    account
}

/// The kept list sent once to `node` on a connection in the public network.
async fn send(account: &TwoNetworks, node: &ListNode) -> Result<bool, SdkError> {
    let networks = Networks::of(&[(PUBLIC, node)]);
    let mut directory = DirectoryClient::connect(&networks, NetworkEntry::public(), "")
        .await
        .unwrap();
    send_kept_list(&mut directory, &account.scene.profile).await
}

#[tokio::test]
async fn the_kept_bytes_go_out_once_and_end_the_wait_of_that_network() {
    let account = with_a_revocation();
    let node = ListNode::without_a_list();

    assert!(send(&account, &node).await.unwrap());

    assert_eq!(node.published(), [account.kept()]);
    let left = all_wait(&[PRIVATE], UnreachedReason::NextCheck);
    assert_eq!(account.waiting(), left);
}

/// A node that takes the list only when the test lets it, and says when it was asked.
#[derive(Clone, Default)]
struct AnswersLater {
    asked: Arc<Notify>,
    answers: Arc<Notify>,
}

impl DirectoryNode for AnswersLater {
    fn node_peer_id(&self) -> Vec<u8> {
        Vec::new()
    }

    async fn request(
        &mut self,
        _request: DirectoryRequest,
        _via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        self.asked.notify_one();
        self.answers.notified().await;
        Ok(DirectoryResponse::PublishRecord { version: 3 })
    }
}

impl DirectoryConnector for AnswersLater {
    type Node = Self;

    fn connect_directory(
        &self,
        _entry: NetworkEntry<'_>,
        _address: &str,
    ) -> impl Future<Output = Result<Self, TransportError>> + Send {
        std::future::ready(Ok(self.clone()))
    }
}

#[tokio::test(start_paused = true)]
async fn a_revocation_kept_while_a_send_is_on_its_way_keeps_the_network_waiting() {
    let account = with_a_revocation();
    let node = AnswersLater::default();
    let mut directory = DirectoryClient::connect(&node, NetworkEntry::public(), "")
        .await
        .unwrap();

    let meanwhile = async {
        node.asked.notified().await;
        let both = account.devices_without(&[account.second, account.third]);
        let list = account.scene.list(4, &both);
        account.scene.keep_plain(&list).unwrap();
        node.answers.notify_one();
    };
    let sending = send_kept_list(&mut directory, &account.scene.profile);
    let both = async { tokio::join!(sending, meanwhile).0 };
    let taken = timeout(&TokioTimer, Duration::from_secs(60), both).await;

    assert!(taken.unwrap().unwrap(), "the node took the older list");
    let both = all_wait(&[PRIVATE, PUBLIC], UnreachedReason::NextCheck);
    assert_eq!(account.waiting(), both);
}

#[tokio::test]
async fn a_node_with_a_newer_or_another_list_leaves_the_password_to_ask() {
    for refusal in [Publish::Stale(9), Publish::Conflict] {
        let account = with_a_revocation();
        let node = ListNode::without_a_list();
        node.script(&[refusal]);

        assert!(!send(&account, &node).await.unwrap());

        assert_eq!(node.published().len(), 1, "one try, and nothing is signed");
        let mut expected = all_wait(&[PRIVATE], UnreachedReason::NextCheck);
        expected.extend(all_wait(&[PUBLIC], UnreachedReason::Password));
        assert_eq!(account.waiting(), expected);
    }
}

#[tokio::test]
async fn another_refusal_and_a_lost_answer_leave_the_network_waiting() {
    for failure in [
        Publish::Refuse(ErrorCode::Invalid),
        Publish::Lost { stored: false },
    ] {
        let account = with_a_revocation();
        let node = ListNode::without_a_list();
        node.script(&[failure]);

        assert!(matches!(
            send(&account, &node).await,
            Err(SdkError::Transport(_))
        ));

        let both = all_wait(&[PRIVATE, PUBLIC], UnreachedReason::NextCheck);
        assert_eq!(account.waiting(), both);
    }
}

#[tokio::test]
async fn a_list_with_a_key_of_an_unfinished_linking_is_not_sent() {
    let mut account = with_a_revocation();
    account.devices = account.devices_without(&[account.second]);
    account.keep_an_offered_key(4);
    let node = ListNode::without_a_list();

    assert!(!send(&account, &node).await.unwrap());

    assert_eq!(node.requests(), []);
    assert_eq!(account.waiting().len(), 2);
}

#[tokio::test]
async fn a_standby_device_sends_nothing_and_keeps_the_networks() {
    let account = with_a_revocation();
    let scene = &account.scene;
    let mut holder = DeviceSet::new();
    let larger = key_larger_than(&scene.own_key());
    holder.add(scene.own_id(), larger).unwrap();
    let devices = account.devices_without(&[account.second]);
    let standby = scene.list(4, &devices.merge(&holder).unwrap());
    scene.keep_plain(&standby).unwrap();
    let node = ListNode::without_a_list();

    assert!(!send(&account, &node).await.unwrap());

    assert_eq!(node.requests(), []);
    let both = all_wait(&[PRIVATE, PUBLIC], UnreachedReason::AnotherDevice);
    assert_eq!(account.waiting(), both);
}

#[tokio::test]
async fn a_recovery_that_no_node_confirmed_sends_nothing() {
    let scene = Scene::new();
    let first = scene.joined_list(1, &scene.first_devices(), &[]);
    let (account_id, doc) = (scene.account_id(), scene.identity_doc());
    let kept = scene
        .profile
        .keep_first_unconfirmed_list(&account_id, &doc, first);
    assert!(kept.is_ok());
    let node = ListNode::without_a_list();
    let mut directory = DirectoryClient::new(node.clone());

    assert!(
        !send_kept_list(&mut directory, &scene.profile)
            .await
            .unwrap()
    );

    assert_eq!(node.requests(), []);
}

#[tokio::test]
async fn a_removed_device_sends_nothing() {
    let account = with_a_revocation();
    let scene = &account.scene;
    let removed = account.devices_without(&[account.second, scene.own_key()]);
    scene.receive(&scene.list(4, &removed)).unwrap();
    let node = ListNode::without_a_list();

    assert!(matches!(
        send(&account, &node).await,
        Err(SdkError::OwnDeviceRemoved)
    ));

    assert_eq!(node.requests(), []);
}
