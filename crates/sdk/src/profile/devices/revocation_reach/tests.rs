// SPDX-License-Identifier: AGPL-3.0-only
//! The networks that wait for a revocation, in a real profile with lists really signed: when a
//! network enters the record, what makes it leave, and what a front end reads. A restart is the
//! profile closed and opened again from its files.

use std::{collections::BTreeMap, sync::Mutex, time::Duration};

use pigeon_core::own_list::VerifiedOwnList;
use pigeon_crypto::{
    clock::timeout,
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, observation::intended::ListIntent},
};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::directory::ErrorCode;

use super::{UnreachedNetwork, UnreachedReason};
use crate::{
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    identifiers::NetworkId,
    linking::{ListNode, OfferedListing, Publish},
    own_recheck::NetworkNodes,
    port::{DirectoryConnector, NetworkEntry},
    profile::{
        UserAuthorization,
        own_observation::tests::{Scene, device, new_key},
    },
    revocation::{RevocationError, RevocationReach},
    test_network::sdk_network,
    test_support::signing::{device_list_with_intent, live},
};

/// The name of the record in the database.
const RECORD_NAME: &str = "own.revocation_unreached.v1";

/// A private network of the account, which sorts before the public one.
pub(crate) const PRIVATE: &str = "family";
pub(crate) const PUBLIC: &str = "public";

/// One node in each network, by the network of the connection; a network with no node here cannot
/// be reached. Remembers the networks that were dialled, in order.
#[derive(Default)]
pub(crate) struct Networks {
    nodes: Mutex<BTreeMap<String, ListNode>>,
    dialled: Mutex<Vec<String>>,
}

impl Networks {
    pub(crate) fn of(nodes: &[(&str, &ListNode)]) -> Self {
        let networks = Self::default();
        for (network, node) in nodes {
            networks.up(network, node);
        }
        networks
    }

    /// The node of `network` is back.
    pub(crate) fn up(&self, network: &str, node: &ListNode) {
        let mut nodes = self.nodes.lock().unwrap();
        nodes.insert(network.to_owned(), node.clone());
    }

    pub(crate) fn dialled(&self) -> Vec<String> {
        std::mem::take(&mut *self.dialled.lock().unwrap())
    }
}

impl DirectoryConnector for Networks {
    type Node = ListNode;

    fn connect_directory(
        &self,
        entry: NetworkEntry<'_>,
        _address: &str,
    ) -> impl Future<Output = Result<ListNode, TransportError>> + Send {
        let network = String::from_utf8(entry.network().as_bytes().to_vec()).unwrap();
        self.dialled.lock().unwrap().push(network.clone());
        let node = self.nodes.lock().unwrap().get(&network).cloned();
        let no_route = || TransportError::connect(std::io::Error::other("no route to the node"));
        std::future::ready(node.ok_or_else(no_route))
    }
}

/// The address of one node in each of `networks`, as [`Networks`] takes it.
pub(crate) fn a_node_in(networks: &[&str]) -> Vec<NetworkNodes> {
    let nodes = |network: &&str| NetworkNodes::new(net(network), vec!["node".to_owned()]);
    networks.iter().map(nodes).collect()
}

/// A profile of an account in the networks [`PRIVATE`] and [`PUBLIC`] that lists this device and
/// two others, at version 2.
pub(crate) struct TwoNetworks {
    pub(crate) scene: Scene,
    pub(crate) second: DeviceAuthPublicKey,
    pub(crate) third: DeviceAuthPublicKey,
    /// The devices of the kept list.
    pub(crate) devices: DeviceSet,
    /// The kept list.
    pub(crate) list: Vec<u8>,
}

impl TwoNetworks {
    pub(crate) fn new() -> Self {
        Self::in_networks(&[PRIVATE.as_bytes(), PUBLIC.as_bytes()])
    }

    /// The same account in the public network alone.
    pub(crate) fn only_public() -> Self {
        Self::in_networks(&[PUBLIC.as_bytes()])
    }

    fn in_networks(networks: &[&[u8]]) -> Self {
        let scene = Scene::in_networks(networks);
        scene.baseline();
        let (second, third) = (new_key(), new_key());
        let mut devices = scene.first_devices();
        devices.add(device(2), second).unwrap();
        devices.add(device(3), third).unwrap();
        let list = scene.list(2, &devices);
        scene.keep_plain(&list).unwrap();
        // As signed: a list that goes on from this one keeps the version each key was added at.
        let devices = devices_of(&scene, &list);
        Self {
            scene,
            second,
            third,
            devices,
            list,
        }
    }

    pub(crate) fn authorization(&self) -> UserAuthorization {
        UserAuthorization::for_test(&self.scene.profile.stored_account().unwrap())
    }

    /// Revokes the second device while `node`, in the private network, is the one that answers.
    async fn revoke_over(&self, node: &ListNode) -> Result<RevocationReach, RevocationError> {
        let networks = Networks::of(&[(PRIVATE, node)]);
        let nodes = a_node_in(&[PRIVATE, PUBLIC]);
        let key = crate::identifiers::DeviceAuthPublicKey::from_crypto(self.second);
        let profile = &self.scene.profile;
        profile
            .revoke_device_in_networks(self.authorization(), &networks, &nodes, &key)
            .await
    }

    /// Keeps a revocation of the second device that no network took.
    async fn keep_a_revocation(&self) {
        let node = ListNode::serving(self.list.clone());
        node.script(&[Publish::Refuse(ErrorCode::Invalid)]);
        let refused = self.revoke_over(&node).await;
        assert!(matches!(refused, Err(error) if error.kept()));
    }

    /// The devices of the kept list with `revoked` revoked.
    pub(crate) fn devices_without(&self, revoked: &[DeviceAuthPublicKey]) -> DeviceSet {
        let mut devices = self.devices.clone();
        for key in revoked {
            devices.revoke(key).unwrap();
        }
        devices
    }

    /// The list the profile keeps now.
    pub(crate) fn kept(&self) -> Vec<u8> {
        kept_list(&self.scene)
    }

    /// Keeps a list at `version` that offers a key of a linking and never settles it.
    pub(crate) fn keep_an_offered_key(&mut self, version: u64) {
        let offered = new_key();
        self.devices.add(device(4), offered).unwrap();
        let intent = ListIntent {
            listed: Some(&offered),
            revoked: &[],
        };
        let signed =
            device_list_with_intent(&self.scene.signer(), version, &self.devices, &intent).unwrap();
        let (account_id, doc) = (self.scene.account_id(), self.scene.identity_doc());
        let listing = OfferedListing::for_test(
            crate::identifiers::DeviceAuthPublicKey::from_crypto(offered),
        );
        self.scene
            .profile
            .keep_offered_records(&account_id, &doc, signed, &listing)
            .unwrap();
    }

    /// The record of the networks holds bytes of no form that this version writes.
    pub(crate) fn damage_the_record(&self) {
        let database = &self.scene.profile.database;
        database.put("own.revocation_unreached.v1", &[2]).unwrap();
    }

    pub(crate) fn waiting(&self) -> Vec<UnreachedNetwork> {
        waiting(&self.scene)
    }
}

/// The devices of `list`, a list of the account.
pub(crate) fn devices_of(scene: &Scene, list: &[u8]) -> DeviceSet {
    let list = VerifiedOwnList::verify(list.to_vec(), &scene.keys()).unwrap();
    list.devices().clone()
}

pub(crate) fn kept_list(scene: &Scene) -> Vec<u8> {
    let records = scene.profile.published_records_crypto(&scene.account_id());
    records.unwrap().unwrap().device_list_bytes().to_vec()
}

pub(crate) fn waiting(scene: &Scene) -> Vec<UnreachedNetwork> {
    scene.profile.networks_without_revocation().unwrap()
}

/// `networks`, each waiting for `reason`.
pub(crate) fn all_wait(networks: &[&str], reason: UnreachedReason) -> Vec<UnreachedNetwork> {
    let entry = |network: &&str| UnreachedNetwork {
        network: net(network),
        waits_for: reason,
    };
    networks.iter().map(entry).collect()
}

pub(crate) fn net(name: &str) -> NetworkId {
    sdk_network(name.as_bytes())
}

fn names(networks: &[NetworkId]) -> Vec<&[u8]> {
    networks.iter().map(NetworkId::as_bytes).collect()
}

/// The profile is told that the node of `network` serves `list`.
fn serves(scene: &Scene, network: &str, list: &[u8]) {
    let network = net(network);
    let profile = &scene.profile;
    profile.note_list_served(network.as_proto(), list, &scene.keys());
}

#[test]
fn the_networks_of_the_account_are_those_of_its_document_and_the_public_one() {
    let scene = Scene::in_networks(&[b"work", b"family"]);
    let only_public = scene.profile.account_networks().unwrap();
    assert_eq!(names(&only_public), [b"public"], "no document is kept yet");

    scene.baseline();

    let networks = scene.profile.account_networks().unwrap();
    assert_eq!(names(&networks), [&b"family"[..], b"public", b"work"]);
}

#[tokio::test]
async fn a_kept_revocation_names_every_network_also_after_a_restart() {
    let account = TwoNetworks::new();
    assert_eq!(account.waiting(), [], "nothing was revoked");

    account.keep_a_revocation().await;

    let both = all_wait(&[PRIVATE, PUBLIC], UnreachedReason::NextCheck);
    assert_eq!(account.waiting(), both);
    let scene = account.scene.restart();
    assert_eq!(waiting(&scene), both);
}

#[tokio::test]
async fn a_list_taken_over_a_connection_of_no_named_network_ends_no_wait() {
    let account = TwoNetworks::new();
    account.keep_a_revocation().await;
    let node = ListNode::serving(account.list.clone());

    let reconciled = account
        .scene
        .profile
        .reconcile_device_list(
            account.authorization(),
            &mut DirectoryClient::new(node.clone()),
            &[],
        )
        .await
        .unwrap();

    assert!(reconciled.published);
    assert_eq!(node.published(), [account.kept()]);
    let both = all_wait(&[PRIVATE, PUBLIC], UnreachedReason::NextCheck);
    assert_eq!(account.waiting(), both);
}

#[tokio::test(start_paused = true)]
async fn a_stop_between_the_keep_and_the_first_answer_loses_no_network() {
    let account = TwoNetworks::new();
    let node = ListNode::serving(account.list.clone());
    node.script(&[Publish::Hang { stored: false }]);

    let cut = timeout(
        &TokioTimer,
        Duration::from_secs(60),
        account.revoke_over(&node),
    )
    .await;

    assert!(cut.is_err(), "the node never answers");
    let scene = account.scene.restart();
    assert_ne!(kept_list(&scene), account.list, "the revocation is kept");
    let both = all_wait(&[PRIVATE, PUBLIC], UnreachedReason::NextCheck);
    assert_eq!(waiting(&scene), both);
}

#[tokio::test]
async fn a_network_stops_waiting_when_its_node_takes_the_kept_list() {
    let account = TwoNetworks::new();
    account.keep_a_revocation().await;
    let network = net(PRIVATE);
    let profile = &account.scene.profile;

    profile.note_list_taken(network.as_proto(), &account.list);
    assert_eq!(account.waiting().len(), 2, "it took an older list");
    profile.note_list_taken(network.as_proto(), &account.kept());

    let left = all_wait(&[PUBLIC], UnreachedReason::NextCheck);
    assert_eq!(account.waiting(), left);
}

#[tokio::test]
async fn an_answer_to_the_list_before_a_second_revocation_ends_nothing() {
    let account = TwoNetworks::new();
    account.keep_a_revocation().await;
    let on_its_way = account.kept();
    serves(&account.scene, PRIVATE, &on_its_way);
    assert_eq!(account.waiting().len(), 1);

    let both_revoked = account.devices_without(&[account.second, account.third]);
    account
        .scene
        .receive(&account.scene.list(4, &both_revoked))
        .unwrap();
    assert_eq!(account.waiting().len(), 2, "every network waits again");
    let public = net(PUBLIC);
    let profile = &account.scene.profile;
    profile.note_list_taken(public.as_proto(), &on_its_way);
    serves(&account.scene, PUBLIC, &on_its_way);

    assert_eq!(account.waiting().len(), 2);
}

#[tokio::test]
async fn a_served_list_ends_the_wait_only_when_it_says_every_revocation() {
    let account = TwoNetworks::new();
    account.keep_a_revocation().await;
    let scene = &account.scene;
    let revoking = account.devices_without(&[account.second]);
    let mut damaged = scene.list(5, &revoking);
    let last = damaged.len() - 1;
    damaged[last] ^= 1;

    serves(scene, PRIVATE, &scene.list(5, &account.devices));
    serves(scene, PRIVATE, &damaged);
    assert_eq!(account.waiting().len(), 2);

    serves(scene, PRIVATE, &scene.list(5, &revoking));
    assert_eq!(
        account.waiting(),
        all_wait(&[PUBLIC], UnreachedReason::NextCheck)
    );
}

/// The kept list dropped the revoked key below its floor, so a list that lists the key no longer
/// but has a lower floor would let a holder of an older list keep the key.
#[test]
fn a_served_list_with_a_lower_floor_does_not_end_the_wait() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    scene
        .receive(&scene.list(3, &account.devices_without(&[account.second])))
        .unwrap();
    let live_devices = [
        live(scene.own_id().get(), scene.own_key(), 5),
        live(3, account.third, 5),
    ];
    let compacted = scene.checkpoint_list(6, 4, 1, &live_devices);
    scene.keep_plain(&compacted).unwrap();
    assert_eq!(account.waiting().len(), 2);

    serves(
        scene,
        PRIVATE,
        &scene.checkpoint_list(7, 1, 1, &live_devices),
    );
    assert_eq!(account.waiting().len(), 2);
    serves(scene, PRIVATE, &compacted);

    assert_eq!(
        account.waiting(),
        all_wait(&[PUBLIC], UnreachedReason::NextCheck)
    );
}

/// This device learned the revocation from a list it did not adopt: what it could send does not
/// say it, so only a new signature reaches the networks.
#[test]
fn a_revocation_that_the_kept_list_does_not_hold_needs_the_password() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let revoking = scene.list(3, &account.devices_without(&[account.second]));

    scene.receive(&revoking).unwrap();

    assert_eq!(account.kept(), account.list, "nothing was adopted");
    let both = all_wait(&[PRIVATE, PUBLIC], UnreachedReason::Password);
    assert_eq!(account.waiting(), both);
    let network = net(PRIVATE);
    let profile = &scene.profile;
    profile.note_list_taken(network.as_proto(), &account.list);
    serves(scene, PRIVATE, &account.list);
    assert_eq!(account.waiting(), both, "the kept list ends nothing");
    serves(scene, PRIVATE, &revoking);
    let left = all_wait(&[PUBLIC], UnreachedReason::Password);
    assert_eq!(account.waiting(), left);
}

#[tokio::test]
async fn a_network_whose_use_ended_waits_for_the_list_to_be_published_there() {
    let two = TwoNetworks::new();
    let profile = &two.scene.profile;
    drop(profile.use_for_tests(PRIVATE.as_bytes()));
    let list = two.scene.list(3, &two.devices_without(&[two.second]));
    two.scene.keep_plain(&list).unwrap();
    assert_eq!(
        two.waiting(),
        all_wait(&[PRIVATE, PUBLIC], UnreachedReason::NextCheck)
    );
    profile.end_network(&net(PRIVATE), true).unwrap();

    let ended = [
        all_wait(&[PRIVATE], UnreachedReason::NetworkNotInUse),
        all_wait(&[PUBLIC], UnreachedReason::NextCheck),
    ]
    .concat();
    assert_eq!(two.waiting(), ended);
    let two = TwoNetworks {
        scene: two.scene.restart(),
        ..two
    };
    assert_eq!(two.waiting(), ended, "after a restart");

    let profile = &two.scene.profile;
    let clock = pigeon_platform::clock::SystemClock;
    profile.use_network_again(&net(PRIVATE), &clock).unwrap();
    assert_eq!(
        two.waiting(),
        all_wait(&[PRIVATE, PUBLIC], UnreachedReason::NextCheck)
    );
    // A node of a network whose use ended can still take the list, which ends the wait.
    profile.end_network(&net(PRIVATE), true).unwrap();
    serves(&two.scene, PRIVATE, &list);
    assert_eq!(
        two.waiting(),
        all_wait(&[PUBLIC], UnreachedReason::NextCheck)
    );
}

#[test]
fn a_learned_revocation_that_the_kept_list_adopts_waits_for_the_next_check() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let revoking = scene.list(3, &account.devices_without(&[account.second]));

    scene
        .profile
        .observe_served_own_list(&scene.account_id(), &scene.keys(), &revoking)
        .unwrap();

    assert_eq!(account.kept(), revoking);
    let both = all_wait(&[PRIVATE, PUBLIC], UnreachedReason::NextCheck);
    assert_eq!(account.waiting(), both);
}

#[tokio::test]
async fn a_refused_list_needs_the_password_until_another_list_is_kept() {
    let account = TwoNetworks::new();
    account.keep_a_revocation().await;
    let (profile, network) = (&account.scene.profile, net(PRIVATE));

    profile.note_list_refused(network.as_proto(), 2);
    let both = all_wait(&[PRIVATE, PUBLIC], UnreachedReason::NextCheck);
    assert_eq!(account.waiting(), both, "an older version was refused");
    profile.note_list_refused(network.as_proto(), 3);

    let mut mixed = all_wait(&[PRIVATE], UnreachedReason::Password);
    mixed.extend(all_wait(&[PUBLIC], UnreachedReason::NextCheck));
    assert_eq!(account.waiting(), mixed);
}

#[test]
fn an_offered_key_that_is_not_settled_needs_the_password() {
    let mut account = TwoNetworks::new();
    account
        .scene
        .profile
        .observe_served_own_list(
            &account.scene.account_id(),
            &account.scene.keys(),
            &account
                .scene
                .list(3, &account.devices_without(&[account.second])),
        )
        .unwrap();
    account.devices = account.devices_without(&[account.second]);
    account.keep_an_offered_key(4);

    let both = all_wait(&[PRIVATE, PUBLIC], UnreachedReason::Password);
    assert_eq!(account.waiting(), both);
}

#[tokio::test]
async fn the_removal_of_this_device_deletes_the_record() {
    let account = TwoNetworks::new();
    account.keep_a_revocation().await;
    let scene = &account.scene;
    assert!(Scene::every_record(&scene.profile).contains_key(RECORD_NAME));

    // The list also revokes the third device, so a new entry would show.
    let removed = account.devices_without(&[account.second, account.third, scene.own_key()]);
    scene.receive(&scene.list(4, &removed)).unwrap();

    assert!(!Scene::every_record(&scene.profile).contains_key(RECORD_NAME));
    assert_eq!(account.waiting(), []);
}

#[tokio::test]
async fn a_damaged_record_stops_no_revocation_and_stays_as_it_is() {
    let account = TwoNetworks::new();
    let damaged = [1, 1, 9, b'x'];
    account.scene.damage(RECORD_NAME, &damaged);
    let node = ListNode::serving(account.list.clone());

    let reach = account.revoke_over(&node).await.unwrap();

    assert!(reach.revoked.published);
    let kept = devices_of(&account.scene, &account.kept());
    assert!(kept.revoked().contains(&account.second));
    let stored = Scene::every_record(&account.scene.profile);
    assert_eq!(stored[RECORD_NAME], damaged);
    assert!(matches!(
        account.scene.profile.networks_without_revocation(),
        Err(SdkError::OwnRecordInvalid(_))
    ));
}
