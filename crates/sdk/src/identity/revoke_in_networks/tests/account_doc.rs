// SPDX-License-Identifier: AGPL-3.0-only
//! A revocation starts with the newest document of the account: another device joined the network
//! `work`, which this one never heard of.

use super::*;

const WORK: &str = "work";

/// The document of the account at `version`, from the device that joined [`WORK`].
fn sibling_doc(account: &TwoNetworks, version: u64) -> Vec<u8> {
    account.scene.doc(version, &[PRIVATE, PUBLIC, WORK])
}

#[tokio::test]
async fn a_network_that_another_device_joined_gets_the_revocation() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    let sibling = sibling_doc(&account, 2);
    public.serve_doc(sibling.clone());
    let work = ListNode::serving(account.list.clone());
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public), (WORK, &work)]);
    let nodes = a_node_in(&[PRIVATE, PUBLIC, WORK]);
    let key = SdkDeviceAuthPublicKey::from_crypto(account.second);

    let reach = account
        .scene
        .profile
        .revoke_device_in_networks(account.authorization(), &networks, &nodes, &key)
        .await
        .unwrap();

    assert!(reach.networks_checked);
    assert_eq!(reach.unreached, []);
    assert_eq!(work.published(), [account.kept()]);
    assert_eq!(
        account.scene.kept_doc(),
        sibling,
        "the list kept no older one"
    );
}

#[tokio::test]
async fn a_network_that_another_device_joined_is_named_when_it_has_no_node() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    public.serve_doc(sibling_doc(&account, 2));
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let reach = revoke(&account, &networks).await.unwrap();

    let work = all_wait(&[WORK], UnreachedReason::NextCheck);
    assert_eq!(reach.unreached, work);
    assert_eq!(account.waiting(), work);
    assert_eq!(waiting(&account.scene.restart()), work);
}

#[tokio::test]
async fn a_device_that_leaves_names_a_network_that_another_device_joined() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    public.serve_doc(sibling_doc(&account, 2));
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let reach = revoke_own_key(&account, &networks).await.unwrap();

    assert!(reach.networks_checked);
    let work = all_wait(&[WORK], UnreachedReason::AnotherDevice);
    assert_eq!(reach.unreached, work);
}

/// Each copy lacks a network of the other, so the revocation signs the document that names all.
#[tokio::test]
async fn a_revocation_joins_the_documents_of_two_devices() {
    let account = TwoNetworks::new();
    let (private, public) = both_serving(&account);
    public.serve_doc(account.scene.doc(2, &[PUBLIC, WORK]));
    let networks = Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)]);

    let reach = revoke(&account, &networks).await.unwrap();

    let named = account.scene.profile.account_networks().unwrap();
    assert_eq!(named, [net(PRIVATE), net(PUBLIC), net(WORK)]);
    assert_eq!(public.docs_published(), [account.scene.kept_doc()]);
    let work = all_wait(&[WORK], UnreachedReason::NextCheck);
    assert_eq!(reach.unreached, work);
}

#[tokio::test]
async fn a_revocation_goes_on_and_says_so_when_the_networks_could_not_be_checked() {
    let node_down = |account: &TwoNetworks| {
        let (private, _) = both_serving(account);
        Networks::of(&[(PRIVATE, &private)])
    };
    let node_without_the_document = |account: &TwoNetworks| {
        let (private, _) = both_serving(account);
        let public = ListNode::serving(account.list.clone());
        Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)])
    };
    let node_with_a_damaged_one = |account: &TwoNetworks| {
        let (private, public) = both_serving(account);
        let mut damaged = sibling_doc(account, 2);
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        public.serve_doc(damaged);
        Networks::of(&[(PRIVATE, &private), (PUBLIC, &public)])
    };
    let cases: [&dyn Fn(&TwoNetworks) -> Networks; 3] = [
        &node_down,
        &node_without_the_document,
        &node_with_a_damaged_one,
    ];
    for networks_of in cases {
        let account = TwoNetworks::new();
        let kept = account.scene.kept_doc();

        let reach = revoke(&account, &networks_of(&account)).await.unwrap();

        assert!(reach.revoked.published);
        assert!(!reach.networks_checked);
        assert_eq!(account.scene.kept_doc(), kept);

        let leaves = TwoNetworks::new();
        let reach = revoke_own_key(&leaves, &networks_of(&leaves))
            .await
            .unwrap();

        assert!(reach.revoked.published);
        assert!(!reach.networks_checked);
    }
}

/// The key of this device is on standby: it ends its own key and signs nothing else, so it names
/// the networks of both documents and leaves the kept one.
#[tokio::test]
async fn a_device_on_standby_that_leaves_signs_no_document() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let mut holder = DeviceSet::new();
    let larger = key_larger_than(&scene.own_key());
    holder.add(scene.own_id(), larger).unwrap();
    let list = scene.list(3, &account.devices.merge(&holder).unwrap());
    scene.keep_plain(&list).unwrap();
    let kept = scene.kept_doc();
    let public = ListNode::serving(list);
    public.serve_doc(scene.doc(2, &[PUBLIC, WORK]));

    let reach = revoke_own_key(&account, &Networks::of(&[(PUBLIC, &public)]))
        .await
        .unwrap();

    assert_eq!(public.docs_published(), Vec::<Vec<u8>>::new());
    assert_eq!(scene.kept_doc(), kept);
    let others = all_wait(&[PRIVATE, WORK], UnreachedReason::AnotherDevice);
    assert_eq!(reach.unreached, others);
}
