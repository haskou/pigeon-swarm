// SPDX-License-Identifier: AGPL-3.0-only
//! The takeover of the own document: a real profile, documents really signed, and a double for the
//! node that serves one and keeps what it is sent. The account is in the networks `family` and
//! `public`, and another device of it joined `work`.

use pigeon_core::account::Account;
use pigeon_crypto::mothers;
use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::ErrorCode;

use super::DocUse;
use crate::{
    NetworkUse,
    directory::DirectoryClient,
    error::SdkError,
    identifiers::NetworkId,
    linking::ListNode,
    profile::{
        UnreachedReason,
        own_observation::tests::Scene,
        revocation_reach::tests::{
            Networks, PRIVATE, PUBLIC, TwoNetworks, all_wait, devices_of, net, waiting,
        },
    },
    test_support::{account::TestAccount, signing::live},
};

const WORK: &str = "work";
const ALL: [&str; 3] = [PRIVATE, PUBLIC, WORK];

/// Which use a test asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asked {
    Learn,
    Sign,
}

const BOTH: [Asked; 2] = [Asked::Learn, Asked::Sign];

/// What a call returned and did.
struct Done {
    /// The names of the networks that the call returned.
    networks: Result<Vec<String>, SdkError>,
    published: Vec<Vec<u8>>,
}

/// One call against a node that serves `doc`, or none.
async fn take_over(scene: &Scene, asked: Asked, doc: Option<Vec<u8>>) -> Done {
    let node = ListNode::without_a_list();
    if let Some(doc) = doc {
        node.serve_doc(doc);
    }
    let networks = take_over_at(scene, asked, &node).await;
    Done {
        networks,
        published: node.docs_published(),
    }
}

async fn take_over_at(
    scene: &Scene,
    asked: Asked,
    node: &ListNode,
) -> Result<Vec<String>, SdkError> {
    let account: Account = scene.profile.stored_account().unwrap();
    let usage = match asked {
        Asked::Learn => DocUse::Learn,
        Asked::Sign => DocUse::Sign {
            account: &account,
            joined: None,
        },
    };
    let mut directory = DirectoryClient::new(node.clone());
    let networks = scene
        .profile
        .take_over_own_doc(&mut directory, usage)
        .await?;
    let name = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
    Ok(networks.iter().map(|id| name(id.as_bytes())).collect())
}

fn account_networks(scene: &Scene) -> Vec<NetworkId> {
    scene.profile.account_networks().unwrap()
}

fn nets(names: &[&str]) -> Vec<NetworkId> {
    names.iter().map(|name| net(name)).collect()
}

#[tokio::test]
async fn a_newer_document_that_adds_a_network_is_kept_as_it_was_served() {
    for asked in BOTH {
        let account = TwoNetworks::new();
        let served = account.scene.doc(2, &ALL);

        let done = take_over(&account.scene, asked, Some(served.clone())).await;

        assert_eq!(done.networks.unwrap(), ALL, "{asked:?}");
        assert_eq!(account.scene.kept_doc(), served, "nothing was signed");
        assert_eq!(done.published, Vec::<Vec<u8>>::new());
        assert_eq!(account_networks(&account.scene), nets(&ALL));
        let scene = account.scene.restart();
        assert_eq!(account_networks(&scene), nets(&ALL));
    }
}

#[tokio::test]
async fn an_older_document_changes_nothing_and_a_signer_sends_the_kept_one_again() {
    for asked in BOTH {
        let account = TwoNetworks::new();
        let scene = &account.scene;
        let older = scene.kept_doc();
        take_over(scene, asked, Some(scene.doc(3, &ALL)))
            .await
            .networks
            .unwrap();
        let kept = scene.kept_doc();

        let done = take_over(scene, asked, Some(older)).await;

        assert_eq!(done.networks.unwrap(), ALL, "{asked:?}");
        assert_eq!(scene.kept_doc(), kept);
        let sent = if asked == Asked::Sign {
            vec![kept]
        } else {
            Vec::new()
        };
        assert_eq!(done.published, sent);
    }
}

#[tokio::test]
async fn a_document_that_does_not_verify_or_is_not_there_changes_nothing() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let kept = scene.kept_doc();
    let mut damaged = scene.doc(4, &ALL);
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    let other = TestAccount::in_networks(mothers::provisioning_b(), &[b"family", b"public"]);
    let of_another_account = other.identity_doc();
    for asked in BOTH {
        for served in [&damaged, &of_another_account] {
            let done = take_over(scene, asked, Some(served.clone())).await;

            assert!(matches!(done.networks, Err(SdkError::PeerRecord(_))));
            assert_eq!(done.published, Vec::<Vec<u8>>::new());
        }
        let missing = take_over(scene, asked, None).await;

        assert_eq!(missing.networks, Err(SdkError::OwnRecordsNotPublished));
        assert_eq!(missing.published, Vec::<Vec<u8>>::new());
    }
    assert_eq!(scene.kept_doc(), kept);
}

/// Two devices joined a network each, over different nodes: a higher version, or the same one with
/// other bytes, that lacks a network of this device.
#[tokio::test]
async fn copies_that_lack_a_network_of_each_other_are_joined_by_a_signature_alone() {
    for version in [1, 2] {
        let account = TwoNetworks::new();
        let scene = &account.scene;
        let kept = scene.kept_doc();
        let served = scene.doc(version, &[PUBLIC, WORK]);

        let learned = take_over(scene, Asked::Learn, Some(served.clone())).await;

        assert_eq!(learned.networks.unwrap(), ALL, "all are named");
        assert_eq!(learned.published, Vec::<Vec<u8>>::new());
        assert_eq!(scene.kept_doc(), kept, "nothing changed");

        let signed = take_over(scene, Asked::Sign, Some(served)).await;

        assert_eq!(signed.networks.unwrap(), ALL);
        assert_eq!(account_networks(scene), nets(&ALL));
        let records = scene.profile.kept_own_records().unwrap().unwrap();
        assert_eq!(records.identity_doc_crypto().version(), version + 1);
        assert_eq!(signed.published, [scene.kept_doc()]);
    }
}

#[tokio::test]
async fn a_signed_document_that_the_node_refused_is_sent_again_as_it_was_signed() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let node = ListNode::without_a_list();
    node.serve_doc(scene.doc(2, &[PUBLIC, WORK]));
    node.refuse_next_doc(ErrorCode::QuotaExceeded);

    let refused = take_over_at(scene, Asked::Sign, &node).await;
    assert!(matches!(refused, Err(SdkError::Transport(_))));
    let signed = scene.kept_doc();
    take_over_at(scene, Asked::Sign, &node).await.unwrap();

    assert_eq!(scene.kept_doc(), signed);
    assert_eq!(node.docs_published(), [signed.clone(), signed]);
}

#[tokio::test]
async fn a_removed_device_takes_nothing_over() {
    let scene = Scene::in_networks(&[PRIVATE.as_bytes(), PUBLIC.as_bytes()]);
    scene.remove_this_device();
    let kept = scene.kept_doc();

    for asked in BOTH {
        let done = take_over(&scene, asked, Some(scene.doc(2, &ALL))).await;

        assert_eq!(done.networks, Err(SdkError::OwnDeviceRemoved));
    }

    assert_eq!(scene.kept_doc(), kept);
}

/// Every network known so far showed the revocation, and nobody asked the new one. The served
/// document replaces the kept one, or only a signature joins the two.
#[tokio::test]
async fn a_network_that_another_device_joined_waits_for_a_revocation_known_here() {
    let lacks_one: &[&str] = &[PUBLIC, WORK];
    for named in [&ALL[..], lacks_one] {
        waits_for_a_kept_revocation(named).await;
    }
}

/// This device enters `work` by name, and the document that the node serves shows that another
/// device entered it before: that device may have told it an older list.
#[tokio::test]
async fn a_network_joined_here_that_another_device_joined_first_waits_for_a_known_revocation() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    all_networks_show_a_revocation(&account);
    let stored = scene.profile.stored_account().unwrap();
    let node = ListNode::without_a_list();
    node.serve_doc(scene.doc(2, &ALL));

    let mut directory = DirectoryClient::new(node.clone());
    let work = net(WORK);
    let usage = DocUse::Sign {
        account: &stored,
        joined: Some(work.as_proto()),
    };
    let joined = scene.profile.take_over_own_doc(&mut directory, usage);

    joined.await.unwrap();
    assert_eq!(account_networks(scene), nets(&ALL));
    let waits = all_wait(&[WORK], UnreachedReason::NextCheck);
    assert_eq!(account.waiting(), waits);
}

/// This device revoked the second one, and each network known so far showed it.
fn all_networks_show_a_revocation(account: &TwoNetworks) {
    let scene = &account.scene;
    let revoking = scene.list(3, &account.devices_without(&[account.second]));
    let (account_id, keys) = (scene.account_id(), scene.keys());
    let profile = &scene.profile;
    profile
        .observe_served_own_list(&account_id, &keys, &revoking)
        .unwrap();
    for network in [PRIVATE, PUBLIC] {
        profile.note_list_served(net(network).as_proto(), &revoking, &keys);
    }
    assert_eq!(account.waiting(), []);
}

/// A node serves the document of another device that names the networks `named`.
async fn waits_for_a_kept_revocation(named: &[&str]) {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    all_networks_show_a_revocation(&account);

    take_over(scene, Asked::Learn, Some(scene.doc(2, named)))
        .await
        .networks
        .unwrap();

    let work = all_wait(&[WORK], UnreachedReason::NextCheck);
    assert_eq!(account.waiting(), work, "{named:?}");
}

/// As above, with a revocation that this device learned from a list it did not adopt.
#[tokio::test]
async fn a_network_that_another_device_joined_waits_for_a_revocation_the_kept_list_lacks() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let revoking = scene.list(3, &account.devices_without(&[account.second]));
    scene.receive(&revoking).unwrap();
    assert_eq!(account.kept(), account.list, "nothing was adopted");
    for network in [PRIVATE, PUBLIC] {
        let network = net(network);
        scene
            .profile
            .note_list_served(network.as_proto(), &revoking, &scene.keys());
    }
    assert_eq!(account.waiting(), []);

    take_over(scene, Asked::Learn, Some(scene.doc(2, &ALL)))
        .await
        .networks
        .unwrap();

    let work = all_wait(&[WORK], UnreachedReason::Password);
    assert_eq!(account.waiting(), work);
}

/// As above, with a kept list that names no revoked key any more: its floor says that some were.
#[tokio::test]
async fn a_network_that_another_device_joined_waits_for_the_floor_of_the_kept_list() {
    let scene = &Scene::in_networks(&[PRIVATE.as_bytes(), PUBLIC.as_bytes()]);
    scene.baseline();
    let devices = [live(scene.own_id().get(), scene.own_key(), 5)];
    let compacted = scene.checkpoint_list(6, 4, 1, &devices);
    scene.keep_plain(&compacted).unwrap();
    assert_eq!(devices_of(scene, &compacted).revoked().len(), 0);
    for network in [PRIVATE, PUBLIC] {
        let network = net(network);
        scene
            .profile
            .note_list_served(network.as_proto(), &compacted, &scene.keys());
    }
    assert_eq!(waiting(scene), []);

    take_over(scene, Asked::Learn, Some(scene.doc(2, &ALL)))
        .await
        .networks
        .unwrap();

    let work = all_wait(&[WORK], UnreachedReason::NextCheck);
    assert_eq!(waiting(scene), work);
}

#[tokio::test]
async fn a_network_waits_for_nothing_when_no_device_was_revoked() {
    let account = TwoNetworks::new();
    let scene = &account.scene;

    take_over(scene, Asked::Learn, Some(scene.doc(2, &ALL)))
        .await
        .networks
        .unwrap();

    assert_eq!(account.waiting(), []);
}

#[tokio::test]
async fn a_caller_that_names_nodes_gets_the_networks_of_the_newest_document() {
    let account = TwoNetworks::new();
    let profile = &account.scene.profile;
    let node = ListNode::without_a_list();
    let networks = Networks::of(&[(PUBLIC, &node)]);

    let missing = profile.newest_account_networks(&networks, "node").await;
    assert_eq!(missing.unwrap(), nets(&[PRIVATE, PUBLIC]));
    let nobody = profile
        .newest_account_networks(&Networks::default(), "node")
        .await;
    assert_eq!(nobody.unwrap(), nets(&[PRIVATE, PUBLIC]));

    // Only a signature joins it with the kept one, and its network is named all the same.
    node.serve_doc(account.scene.doc(2, &[PUBLIC, WORK]));
    let named = profile.newest_account_networks(&networks, "node").await;
    assert_eq!(named.unwrap(), nets(&ALL));
    assert_eq!(networks.dialled(), [PUBLIC, PUBLIC]);
}

#[tokio::test]
async fn a_document_that_adds_a_network_whose_use_ended_leaves_it_out_of_use() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    drop(scene.profile.use_for_tests(WORK.as_bytes()));
    scene.profile.end_network(&net(WORK), false).unwrap();

    let done = take_over(scene, Asked::Learn, Some(scene.doc(2, &ALL))).await;

    assert_eq!(done.networks.unwrap(), ALL);
    assert_eq!(account_networks(scene), nets(&ALL));
    assert!(matches!(
        scene.profile.use_of(&net(WORK)),
        Err(SdkError::NetworkNotInUse)
    ));
    assert_eq!(
        scene.profile.use_network_again(&net(WORK), &SystemClock),
        Ok(NetworkUse::Again)
    );
}
