// SPDX-License-Identifier: AGPL-3.0-only
//! A grant that arrives on a `0x01` record is kept only after one receive-side
//! R3 (spec section 4.5.5, "Rules for sending and accepting a grant", ADR 0021
//! section 2.5). Real `SQLCipher` files, real libsignal sessions, real signed
//! lists and real grants; the only double is the directory connection, which
//! serves what a node would and counts what is asked of it.
//!
//! The scene: Alice's account has two devices, the existing one (device 1) and
//! the device N that was just linked (device 2). Bob accepted Alice and holds
//! her list from before the linking, so N is not in it. N sends Bob its first
//! message, which carries the grant of N's mailbox, and Bob opens it on a
//! `0x01` record: the grant leaves the open as a `HeldGrant` and the
//! confirmation (`device_send/grant_confirm.rs`) decides.

use crate::identifiers::NetworkId as SdkNetworkId;

use crate::mailbox_vault::MailboxVault as _;
use crate::profile::tests::log_capture::Capture;
use pigeon_crypto::{log_forms::Watched, write_grant::ReceivedWriteGrant};
use pigeon_proto::directory::{DirectoryResponse, ErrorCode};
use pigeon_store::correspondents;

use super::{
    super::{
        confirmation::{alices_devices, held_list_bytes, serve_list},
        own_support::{Siblings, both, keep, list_of, revoking, siblings},
        revoked_support::{id_reuse_list, key_of, learn, standby_list},
    },
    *,
};
use crate::scripted::device_list_fetches;
use crate::{
    directory::DirectoryClient,
    grant_node::{address_of_node, node_for_tests},
    profile::devices::grants::{
        gate::{Held, HeldGrant},
        receive::{GrantKeeper, GrantTurn},
    },
    scripted::{ScriptedNode, serving},
    test_profile_net::address,
    test_type_probes::{assert_zeroize_on_drop, implements},
};

/// What a test of this module needs of the scene.
struct Linked {
    /// The existing device of Alice: device 1 of her account.
    one: Party,
    /// The device N Alice linked: device 2 of her account.
    n: Party,
    /// Bob, an accepted correspondent of Alice with a mailbox in `public`.
    bob: Party,
    /// N's first message to Bob, which carries the grant of N's mailbox.
    first: Vec<u8>,
}

/// Bob holds the list of Alice's first device only (`FIRST_VERSION`), has
/// accepted her and has a mailbox; N, which the list of version 2 names, has a
/// mailbox, accepted Bob and sent him its first message.
async fn the_new_device_wrote_first() -> Linked {
    let Siblings { one, two: n } = siblings().await;
    let mut bob = party("bob", 3).await;
    // N's own `IdentityDoc` (the one it attaches), with the list of before the linking.
    learn(&bob, &n, &one.device_list).unwrap();
    with_mailbox(&bob, b"public");
    bob.profile
        .add_correspondent_crypto(&n.account_id())
        .unwrap();
    may_grant(&n, &bob);
    let first = send(&n, &mut bob, b"hello from the new device")
        .await
        .unwrap();
    Linked { one, n, bob, first }
}

/// `bob` opens `blob` with a fresh inbox, the way the receiver does, and gets
/// the grant it held back.
fn opens_holding(bob: &Party, sealed: &[u8]) -> (Read, Option<HeldGrant>) {
    let (received, held) = bob
        .profile
        .inbox(clock())
        .read_from(&bob.account, sealed, BlobSource::Mailbox)
        .unwrap();
    let held = held.map(|held| match held {
        Held::Correspondent(held) => held,
        Held::Own(_) => panic!("a correspondent's message held a sibling's grant"),
    });
    (received, held)
}

/// The receiver's confirmation of `held` on `directory`.
async fn confirms<N: crate::port::DirectoryNode>(
    bob: &Party,
    directory: &mut DirectoryClient<N>,
    held: HeldGrant,
) {
    directory
        .confirm(
            &bob.profile,
            &bob.account,
            &clock(),
            &mut GrantTurn::new(held),
        )
        .await;
}

/// A directory that answers `answers` in order, then nothing.
fn answering(answers: Vec<DirectoryResponse>) -> DirectoryClient<ScriptedNode> {
    DirectoryClient::new(ScriptedNode::answering(answers))
}

/// Whether Bob keeps no grant of N and still holds its record at `0x01`.
fn bob_kept_nothing(bob: &Party, n: &Party) {
    assert_eq!(held_grant(bob, &n.remote(), b"public"), None);
    assert_eq!(bob.row_for(n).unwrap()[0], BOUND_NOT_CONFIRMED);
}

#[tokio::test]
async fn a_grant_from_a_correspondents_new_device_on_a_bound_record_is_kept_after_one_fetch() {
    let Linked {
        mut n, bob, first, ..
    } = the_new_device_wrote_first().await;

    let (received, held) = opens_holding(&bob, &first);
    let attached = held_list_bytes(&bob, &n);

    assert_eq!(received.as_slice(), b"hello from the new device");
    assert!(held.is_some(), "the grant leaves the open as a held grant");
    assert_eq!(bob.row_for(&n).unwrap()[0], BOUND_NOT_CONFIRMED);
    assert_eq!(
        held_grant(&bob, &n.remote(), b"public"),
        None,
        "nothing is stored before the fetch"
    );
    let asked = device_list_fetches(&n.served.node().requests);
    confirms(&bob, &mut n.served, held.unwrap()).await;

    assert_eq!(
        device_list_fetches(&n.served.node().requests) - asked,
        1,
        "one fetch"
    );
    assert_eq!(held_grant(&bob, &n.remote(), b"public"), Some(1));
    assert_eq!(bob.row_for(&n).unwrap()[0], SEND_READY);
    assert_eq!(held_list_bytes(&bob, &n), attached, "the same list, kept");
    let contact = bob
        .profile
        .contact_crypto(&n.account_id())
        .unwrap()
        .unwrap();
    assert!(
        contact
            .device_list_crypto()
            .active_device(n.account.device_id())
            .is_some()
    );
}

/// The user of the account did accept, so a message with no text of a device the profile never saw
/// makes no request and is not refused as one: its grant is held and kept as that of a text.
#[tokio::test]
async fn a_grant_only_message_of_a_new_device_of_an_accepted_contact_is_still_kept() {
    let Siblings { one, two: mut n } = siblings().await;
    let mut bob = party("bob", 3).await;
    learn(&bob, &n, &one.device_list).unwrap();
    correspondent_with_a_mailbox(&bob, &n);
    may_grant(&n, &bob);
    let message = grant_only(&n, &mut bob).await.unwrap();
    assert!(starts_session(&message));
    assert!(bob.row_for(&n).is_none(), "bob never saw the device");

    let (received, held) = opens_holding(&bob, &message);
    confirms(&bob, &mut n.served, held.expect("the grant is held")).await;

    assert!(matches!(*received, Received::Control), "no text");
    assert_eq!(held_grant(&bob, &n.remote(), b"public"), Some(1));
}

#[tokio::test]
async fn a_stranger_causes_no_fetch() {
    let Linked { one, n, bob, first } = the_new_device_wrote_first().await;
    // Carol holds Alice's list and has a mailbox, but never accepted Alice's
    // account; N accepted her, so its message carries the grant.
    let mut carol = party("carol", 3).await;
    learn(&carol, &n, &one.device_list).unwrap();
    with_mailbox(&carol, b"public");
    n.profile
        .add_correspondent_crypto(&carol.account_id())
        .unwrap();
    let first_to_carol = send(&n, &mut carol, b"hello carol").await.unwrap();
    let asked = device_list_fetches(&n.served.node().requests);

    let (received, held) = opens_holding(&carol, &first_to_carol);

    assert_eq!(received.as_slice(), b"hello carol");
    assert!(held.is_none(), "a stranger's grant is not even held");
    assert_eq!(
        device_list_fetches(&n.served.node().requests),
        asked,
        "no fetch"
    );
    bob_kept_nothing(&carol, &n);
    // The control: the same sender to an accepted correspondent is held.
    let (_received, held) = opens_holding(&bob, &first);
    assert!(held.is_some());
}

/// Bob, who accepted `peer`'s account and has a mailbox in `public`.
fn correspondent_with_a_mailbox(bob: &Party, peer: &Party) {
    with_mailbox(bob, b"public");
    bob.profile
        .add_correspondent_crypto(&peer.account_id())
        .unwrap();
}

/// `bob` holds a grant `sender` sent on a `0x01` record, with `networks` as the
/// networks the sender's `IdentityDoc` lists.
fn holds_for(bob: &Party, sender: &RemoteDevice, networks: &[NetworkId], name: &[u8]) -> bool {
    let source = GrantSource {
        held_holder: None,
        sender,
        sender_networks: networks,
    };
    bob.profile
        .hold_bound_record_grant(&source, received_grant(name))
        .is_some()
}

#[tokio::test]
async fn each_cheap_check_refuses_with_no_fetch() {
    let alice = party("alice", 0).await;
    let bob = party("bob", 0).await;
    let sender = alice.remote();
    let networks = [public()];
    // The control: every check passes.
    correspondent_with_a_mailbox(&bob, &alice);
    assert!(holds_for(&bob, &sender, &networks, b"public"));

    // (a) The sender is the own account, with every other check passing.
    let own = bob.remote();
    correspondents::add_for_a_test(&bob.profile.database, &bob.account_id()).unwrap();
    assert!(!holds_for(&bob, &own, &networks, b"public"), "own account");

    // (c) The network is not one the sender's `IdentityDoc` lists.
    assert!(!holds_for(&bob, &sender, &[network(b"private")], b"public"));

    // (d) Bob has no mailbox in the network the grant is for.
    let both_networks = [public(), network(b"private")];
    assert!(!holds_for(&bob, &sender, &both_networks, b"private"));
    with_mailbox(&bob, b"private");
    assert!(holds_for(&bob, &sender, &both_networks, b"private"));
}

/// The grant of the registration `version` of a mailbox in `name` that `bob` holds back from
/// `sender`.
fn held_of_version(bob: &Party, sender: &RemoteDevice, name: &[u8], version: u64) -> HeldGrant {
    holds_back(bob, sender, received_grant_of_version(name, version))
}

/// `grant`, which `bob` holds back from `sender`.
fn holds_back(bob: &Party, sender: &RemoteDevice, grant: ReceivedWriteGrant) -> HeldGrant {
    let source = GrantSource {
        held_holder: None,
        sender,
        sender_networks: &[public(), network(b"private")],
    };
    bob.profile.hold_bound_record_grant(&source, grant).unwrap()
}

#[tokio::test]
async fn of_two_grants_of_one_device_that_wait_the_newer_is_kept() {
    for (first_version, second_version) in [(1, 2), (2, 1)] {
        let Linked {
            mut n, bob, first, ..
        } = the_new_device_wrote_first().await;
        drop(opens_holding(&bob, &first));
        let sender = n.remote();
        let mut turn = GrantTurn::new(held_of_version(&bob, &sender, b"public", first_version));

        let left = turn.absorbs(held_of_version(&bob, &sender, b"public", second_version));

        assert!(left.is_none(), "one of the two is left");
        confirms(&bob, &mut n.served, turn.held.unwrap()).await;
        assert_eq!(held_grant(&bob, &sender, b"public"), Some(2));
    }
}

/// A mailbox that moves is registered at a higher version, so another node at the same version is
/// no news.
#[tokio::test]
async fn of_two_grants_of_one_version_that_wait_the_first_is_kept() {
    let Linked {
        mut n, bob, first, ..
    } = the_new_device_wrote_first().await;
    drop(opens_holding(&bob, &first));
    let sender = n.remote();
    let [waits, comes] = [1, 2].map(|node| {
        let grant = received_grant_naming(node_for_tests(node).as_bytes());
        holds_back(&bob, &sender, grant)
    });
    let mut turn = GrantTurn::new(waits);

    assert!(turn.absorbs(comes).is_none(), "one of the two is left");

    confirms(&bob, &mut n.served, turn.held.unwrap()).await;
    let kept = bob.profile.held_grant(&sender, &public()).unwrap().unwrap();
    assert_eq!(address_of_node(kept.node()), Some(address(1)));
}

#[tokio::test]
async fn a_grant_that_waits_takes_no_grant_of_another_device_or_network() {
    let Linked { one, n, bob, .. } = the_new_device_wrote_first().await;
    with_mailbox(&bob, b"private");
    let mut turn = GrantTurn::new(held_of_version(&bob, &n.remote(), b"public", 1));

    for (sender, name) in [
        (one.remote(), &b"public"[..]),
        (n.remote(), &b"private"[..]),
    ] {
        let other = held_of_version(&bob, &sender, name, 2);
        assert!(turn.absorbs(other).is_some(), "it waits for itself");
    }
}

#[tokio::test]
async fn a_sender_that_is_no_correspondent_or_a_malformed_record_holds_no_grant() {
    let alice = party("alice", 0).await;
    let bob = party("bob", 0).await;
    let sender = alice.remote();
    let networks = [public()];
    with_mailbox(&bob, b"public");

    // (b) Not an accepted correspondent.
    assert!(!holds_for(&bob, &sender, &networks, b"public"));

    // (e) A record that is not what the store writes is never read as one.
    let plant = |value: &[u8]| {
        correspondents::plant_row_for_a_test(&bob.profile.database, &alice.account_id(), value)
            .unwrap();
    };
    plant(&[2]);
    assert!(!holds_for(&bob, &sender, &networks, b"public"));

    // The control: the store's own record.
    plant(&[2, 1]);
    assert!(holds_for(&bob, &sender, &networks, b"public"));
}

/// Bob opens N's first message and confirms it against the list `served` makes
/// (from the existing device and N): the grant is dropped, what the answer
/// taught is stored and the blob was delivered.
async fn a_served_list_drops_the_grant(
    served: impl FnOnce(&Party, &Party) -> Vec<u8>,
) -> (Party, Party) {
    let Linked { one, n, bob, first } = the_new_device_wrote_first().await;
    let list = served(&one, &n);
    let (received, held) = opens_holding(&bob, &first);
    assert_eq!(received.as_slice(), b"hello from the new device");
    let mut directory = serving(list.clone()).await;

    confirms(&bob, &mut directory, held.unwrap()).await;

    assert_eq!(device_list_fetches(&directory.node().requests), 1);
    assert_eq!(held_grant(&bob, &n.remote(), b"public"), None);
    assert_eq!(held_list_bytes(&bob, &n), list, "what the answer taught");
    (n, bob)
}

#[tokio::test]
async fn a_list_that_revokes_the_sender_drops_the_grant_and_deletes_its_row() {
    let (n, bob) = Box::pin(a_served_list_drops_the_grant(|one, n| {
        let mut devices = both(one, n);
        devices.revoke(&key_of(n)).unwrap();
        list_of(n, 3, &devices)
    }))
    .await;

    assert!(
        bob.row_for(&n).is_none(),
        "the revoked key's row is deleted"
    );
}

#[tokio::test]
async fn a_list_that_makes_the_sender_a_standby_key_drops_the_grant() {
    let (n, bob) = Box::pin(a_served_list_drops_the_grant(|_, n| standby_list(n, 3))).await;

    assert_eq!(bob.row_for(&n).unwrap()[0], BOUND_NOT_CONFIRMED);
}

#[tokio::test]
async fn a_list_that_gives_the_id_to_another_key_drops_the_grant() {
    let (_n, _bob) = Box::pin(a_served_list_drops_the_grant(|_, n| id_reuse_list(n, 3).0)).await;
}

#[tokio::test]
async fn an_older_served_list_keeps_no_grant() {
    let Linked { n, bob, first, .. } = the_new_device_wrote_first().await;
    let (_received, held) = opens_holding(&bob, &first);
    let attached = held_list_bytes(&bob, &n);
    let mut directory = serving(alices_list_v1(&n)).await;

    confirms(&bob, &mut directory, held.unwrap()).await;

    assert_eq!(device_list_fetches(&directory.node().requests), 1);
    bob_kept_nothing(&bob, &n);
    assert_eq!(held_list_bytes(&bob, &n), attached, "the held list is kept");
}

/// Alice's list of `FIRST_VERSION` that names N only.
fn alices_list_v1(n: &Party) -> Vec<u8> {
    list_of(n, FIRST_VERSION, &alices_devices(n))
}

#[tokio::test]
async fn a_fork_keeps_no_grant() {
    let Linked { n, bob, first, .. } = the_new_device_wrote_first().await;
    let (_received, held) = opens_holding(&bob, &first);
    // Same version as the held list, other content: a fork.
    let fork = list_of(&n, FIRST_VERSION + 1, &alices_devices(&n));
    let mut directory = serving(fork).await;

    confirms(&bob, &mut directory, held.unwrap()).await;

    assert_eq!(device_list_fetches(&directory.node().requests), 1);
    bob_kept_nothing(&bob, &n);
}

/// A fork of a list that already names the sender: the one case where the
/// equivocation, not a missing holder, is what refuses.
#[tokio::test]
async fn a_fork_of_a_held_list_that_names_the_sender_keeps_no_grant() {
    let Linked { one, n, bob, first } = the_new_device_wrote_first().await;
    let (_received, held) = opens_holding(&bob, &first);
    // Bob learns the list of version 3 that names N and a third device; the
    // record stays `0x01`.
    let third = pigeon_crypto::mothers::device_auth_public_key();
    let mut held_devices = both(&one, &n);
    held_devices.add(DeviceId::new(3).unwrap(), third).unwrap();
    learn(&bob, &n, &list_of(&n, 3, &held_devices)).unwrap();
    assert_eq!(bob.row_for(&n).unwrap()[0], BOUND_NOT_CONFIRMED);
    // Another list signed for version 3 that revokes the third device, which
    // Bob holds as active: a fork that teaches a revocation. (One that teaches
    // nothing is only not newer.)
    let devices = revoking(held_devices, 3, &third);
    let mut directory = serving(list_of(&n, 3, &devices)).await;

    confirms(&bob, &mut directory, held.unwrap()).await;

    assert_eq!(device_list_fetches(&directory.node().requests), 1);
    assert_eq!(held_grant(&bob, &n.remote(), b"public"), None);
    assert_eq!(bob.row_for(&n).unwrap()[0], BOUND_NOT_CONFIRMED);
}

#[tokio::test]
async fn no_answer_or_not_found_keeps_no_grant_and_the_blob_is_still_delivered() {
    for answers in [vec![], vec![DirectoryResponse::error(ErrorCode::NotFound)]] {
        let Linked { n, bob, first, .. } = the_new_device_wrote_first().await;
        let (received, held) = opens_holding(&bob, &first);
        let mut directory = answering(answers);

        confirms(&bob, &mut directory, held.unwrap()).await;

        assert_eq!(received.as_slice(), b"hello from the new device");
        assert_eq!(directory.node().requests.len(), 1, "one request, no retry");
        bob_kept_nothing(&bob, &n);
    }
}

#[tokio::test]
async fn a_device_gets_one_fetch_per_open_whatever_the_answer_was() {
    let Linked {
        mut n,
        mut bob,
        first,
        ..
    } = the_new_device_wrote_first().await;
    let (_received, held) = opens_holding(&bob, &first);
    let mut silent = answering(vec![]);
    confirms(&bob, &mut silent, held.unwrap()).await;
    assert_eq!(silent.node().requests.len(), 1);
    bob_kept_nothing(&bob, &n);

    // A second held grant from the same device in this open: no fetch at all,
    // the failed one counted.
    let again = n.remote();
    let source = GrantSource {
        held_holder: None,
        sender: &again,
        sender_networks: &[public()],
    };
    let second = bob
        .profile
        .hold_bound_record_grant(&source, received_grant(b"public"))
        .unwrap();
    let mut counting = serving(held_list_bytes(&bob, &n)).await;
    confirms(&bob, &mut counting, second).await;
    assert_eq!(
        device_list_fetches(&counting.node().requests),
        0,
        "the device was tried"
    );
    bob_kept_nothing(&bob, &n);

    // The profile opened again: the next held grant fetches once.
    bob.restart();
    let third = bob
        .profile
        .hold_bound_record_grant(&source, received_grant(b"public"))
        .unwrap();
    confirms(&bob, &mut n.served, third).await;
    assert_eq!(held_grant(&bob, &n.remote(), b"public"), Some(1));
}

/// `party` lists the networks `private` and `public` in its `IdentityDoc`, which it serves, and has a
/// mailbox in the first.
async fn joins_a_second_network(party: &mut Party) {
    let own = party.profile.published_records_crypto(&party.account_id());
    let list = own.unwrap().unwrap().device_list_bytes().to_vec();
    let identity = party.account.identity().unwrap();
    let identity_pq = party.account.identity_pq().unwrap();
    let networks = network_ids(&[b"private".to_vec(), b"public".to_vec()]).unwrap();
    party.identity_doc = RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .identity_doc(FIRST_VERSION + 1, networks, None)
        .unwrap();
    keep(party, &list);
    let (doc, permit) = (
        party.identity_doc.clone(),
        crate::port::SendPermit::for_test(),
    );
    party
        .served
        .publish_record_proto(RecordKind::IdentityDoc, doc, permit)
        .await
        .unwrap();
    with_mailbox(party, b"private");
}

/// Both messages came on the `0x01` record, before a node served the list that names the device.
#[tokio::test]
async fn the_grants_of_one_new_device_for_two_networks_are_both_kept_after_one_fetch() {
    let Siblings { one, two: mut n } = siblings().await;
    let mut bob = party("bob", 3).await;
    joins_a_second_network(&mut n).await;
    joins_a_second_network(&mut bob).await;
    learn(&bob, &n, &one.device_list).unwrap();
    correspondent_with_a_mailbox(&bob, &n);
    may_grant(&n, &bob);
    let in_public = grant_only(&n, &mut bob).await.unwrap();
    let (peer, device) = (bob.account_id(), bob.account.device_id());
    let private = network(b"private");
    let in_private = grant_only_in(&n, &mut bob.served, &peer, device, &private).await;
    let held = [in_public, in_private.unwrap()].map(|message| opens_holding(&bob, &message).1);
    let asked = device_list_fetches(&n.served.node().requests);

    for grant in held {
        confirms(&bob, &mut n.served, grant.expect("each is held")).await;
    }

    let fetches = device_list_fetches(&n.served.node().requests) - asked;
    assert_eq!(fetches, 1, "one fetch for the device");
    assert_eq!(held_grant(&bob, &n.remote(), b"public"), Some(1));
    assert_eq!(held_grant(&bob, &n.remote(), b"private"), Some(1));
}

#[tokio::test]
async fn two_devices_of_one_correspondent_each_get_their_one_fetch() {
    let Siblings { one, two } = siblings().await;
    let three = party_as_device("sibling", 3, 3).await;
    let mut devices = both(&one, &two);
    devices
        .add(three.account.device_id(), key_of(&three))
        .unwrap();
    let list = list_of(&one, 3, &devices);
    // The devices of an account share its one `IdentityDoc`: version 2, signed
    // once, kept by each of them with the list that names all three.
    let identity = one.account.identity().unwrap();
    let identity_pq = one.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let doc = signer
        .identity_doc(
            FIRST_VERSION + 1,
            network_ids(&[b"public".to_vec()]).unwrap(),
            None,
        )
        .unwrap();
    for device in [&one, &two, &three] {
        device
            .profile
            .keep_published_records(&device.account_id(), &doc, &list)
            .unwrap();
    }
    let mut bob = party("bob", 3).await;
    bob.profile
        .accept_contact_crypto(&two.account_id(), &doc, &one.device_list)
        .unwrap();
    correspondent_with_a_mailbox(&bob, &two);
    let mut firsts = Vec::new();
    for device in [&two, &three] {
        may_grant(device, &bob);
        firsts.push(send(device, &mut bob, b"hello").await.unwrap());
    }
    let mut directory = serving(list).await;

    for first in &firsts {
        let (_received, held) = opens_holding(&bob, first);
        confirms(&bob, &mut directory, held.unwrap()).await;
    }

    assert_eq!(
        device_list_fetches(&directory.node().requests),
        2,
        "one fetch per device address"
    );
    for device in [&two, &three] {
        assert_eq!(held_grant(&bob, &device.remote(), b"public"), Some(1));
        assert_eq!(bob.row_for(device).unwrap()[0], SEND_READY);
    }
}

/// On a `0x02` record the receive gate judges the grant at once and nothing is
/// held for a fetch: the grant of N's established message is stored by the
/// gate and the open hands out no `HeldGrant`.
#[tokio::test]
async fn a_grant_on_a_send_ready_record_is_never_held_for_a_fetch() {
    let Linked {
        mut n,
        mut bob,
        first,
        ..
    } = the_new_device_wrote_first().await;
    let (_received, held) = opens_holding(&bob, &first);
    confirms(&bob, &mut n.served, held.unwrap()).await;
    let reply = send(&bob, &mut n, b"a reply").await.unwrap();
    assert_eq!(open(&n, &reply).unwrap().as_slice(), b"a reply");
    let established = send(&n, &mut bob, b"an established message").await.unwrap();
    assert_eq!(bob.row_for(&n).unwrap()[0], SEND_READY);

    let (received, held) = opens_holding(&bob, &established);

    assert_eq!(received.as_slice(), b"an established message");
    assert!(held.is_none(), "a 0x02 record holds nothing for a fetch");
    assert_eq!(held_grant(&bob, &n.remote(), b"public"), Some(1));
}

#[tokio::test]
async fn an_established_message_on_a_bound_record_is_confirmed_the_same_way() {
    let Linked {
        mut n,
        mut bob,
        first,
        ..
    } = the_new_device_wrote_first().await;
    let (_received, held) = opens_holding(&bob, &first);
    confirms(&bob, &mut n.served, held.unwrap()).await;
    // Bob answers, N opens the answer and writes on the established session.
    let reply = send(&bob, &mut n, b"a reply").await.unwrap();
    assert_eq!(open(&n, &reply).unwrap().as_slice(), b"a reply");
    let established = send(&n, &mut bob, b"an established message").await.unwrap();
    assert!(!starts_session(&established));
    // The next open of the profile finds the record as a bound one: the
    // provenance byte is the first byte of the row.
    bob.restart();
    let mut row = bob.row_for(&n).unwrap();
    row[0] = BOUND_NOT_CONFIRMED;
    bob.plant_row_for(&n, &row);
    let asked = device_list_fetches(&n.served.node().requests);

    let (received, held) = opens_holding(&bob, &established);

    assert_eq!(received.as_slice(), b"an established message");
    assert!(held.is_some(), "the established message carries the grant");
    confirms(&bob, &mut n.served, held.unwrap()).await;
    assert_eq!(
        device_list_fetches(&n.served.node().requests) - asked,
        1,
        "one fetch"
    );
    assert_eq!(bob.row_for(&n).unwrap()[0], SEND_READY);
}

// The next send after the confirmation

#[tokio::test]
async fn the_next_send_to_the_device_still_runs_its_first_send_fetch() {
    let Linked {
        mut n, bob, first, ..
    } = the_new_device_wrote_first().await;
    let (_received, held) = opens_holding(&bob, &first);
    confirms(&bob, &mut n.served, held.unwrap()).await;
    let asked = device_list_fetches(&n.served.node().requests);

    send(&bob, &mut n, b"a reply").await.unwrap();

    assert_eq!(
        device_list_fetches(&n.served.node().requests) - asked,
        1,
        "the receive fetch did not count as the first-send fetch of the open"
    );
}

#[tokio::test]
async fn a_grant_whose_record_was_confirmed_before_its_turn_is_kept_with_no_fetch() {
    let Linked {
        mut n, bob, first, ..
    } = the_new_device_wrote_first().await;
    let (_received, held) = opens_holding(&bob, &first);
    // A send of Bob to N confirms the record by its own R3.
    send(&bob, &mut n, b"a reply").await.unwrap();
    assert_eq!(bob.row_for(&n).unwrap()[0], SEND_READY);
    let asked = device_list_fetches(&n.served.node().requests);

    confirms(&bob, &mut n.served, held.unwrap()).await;

    assert_eq!(
        device_list_fetches(&n.served.node().requests),
        asked,
        "nothing to confirm"
    );
    assert_eq!(held_grant(&bob, &n.remote(), b"public"), Some(1));
    let address = SessionRecordAddress::of(&n.remote()).unwrap();
    let is_left = bob.profile.lists_fetched.try_first_grant_fetch(address);
    assert!(is_left, "the one fetch of the device is not spent");
}

/// The confirmed record alone keeps nothing: the list held at the turn of the grant decides.
#[tokio::test]
async fn a_grant_on_a_confirmed_record_whose_sender_became_a_standby_key_is_dropped() {
    let Linked {
        mut n, bob, first, ..
    } = the_new_device_wrote_first().await;
    let (_received, held) = opens_holding(&bob, &first);
    send(&bob, &mut n, b"a reply").await.unwrap();
    learn(&bob, &n, &standby_list(&n, 3)).unwrap();
    assert_eq!(bob.row_for(&n).unwrap()[0], SEND_READY);
    let asked = device_list_fetches(&n.served.node().requests);

    confirms(&bob, &mut n.served, held.unwrap()).await;

    assert_eq!(held_grant(&bob, &n.remote(), b"public"), None);
    assert_eq!(device_list_fetches(&n.served.node().requests), asked);
}

#[tokio::test]
async fn the_public_open_or_link_path_keeps_no_bound_record_grant_and_fetches_nothing() {
    let Linked { n, bob, first, .. } = the_new_device_wrote_first().await;
    let asked = device_list_fetches(&n.served.node().requests);

    let opened = open_or_link(&bob, &first).await;

    assert!(matches!(opened, InboxOutcome::UnconfirmedMessage(_)));
    assert_eq!(device_list_fetches(&n.served.node().requests), asked);
    bob_kept_nothing(&bob, &n);
}

/// The identifiers of `party` that a log must not print, in every form: its
/// account id and the `Debug` of the account id and of its device (a decimal
/// byte list).
pub(in crate::profile::sessions::first_message::tests) fn identifiers_of(
    label: &str,
    party: &Party,
) -> Watched {
    let account = party.account_id();
    Watched::bytes(label, account.as_bytes())
        .debug(&account)
        .debug(&party.remote())
}

#[test]
fn the_held_grant_has_no_way_to_be_copied_shown_or_written() {
    // The grant inside it wipes itself, and so does everything under it; the
    // binding of the field types to `ReceivedWriteGrant` is in
    // `devices/grants/gate/tests.rs`, which sees the fields.
    fn sender_of(held: &HeldGrant) -> &RemoteDevice {
        held.sender()
    }
    assert_zeroize_on_drop::<ReceivedWriteGrant>();
    let _ = sender_of;
    assert!(!implements!(HeldGrant: std::fmt::Debug));
    assert!(!implements!(HeldGrant: std::fmt::Display));
    assert!(!implements!(HeldGrant: Clone));
    // `serde` is no normal dependency of this crate (`messenger.rs`), so no
    // product code can implement `Serialize` for it.
}

#[tokio::test]
async fn the_hold_and_the_keep_log_nothing_and_name_no_mailbox() {
    let capture = Capture::install();
    for revoked in [false, true] {
        let Linked {
            mut n, bob, first, ..
        } = the_new_device_wrote_first().await;
        let mailbox = n
            .profile
            .load(&SdkNetworkId::from_proto(public()))
            .unwrap()
            .unwrap()
            .mailbox_id();
        let (_received, held) = opens_holding(&bob, &first);
        if revoked {
            let mut devices = alices_devices(&n);
            devices.revoke(&key_of(&n)).unwrap();
            let revoking = list_of(&n, 3, &devices);
            serve_list(&mut n, revoking).await;
        }
        confirms(&bob, &mut n.served, held.unwrap()).await;
        assert_eq!(held_grant(&bob, &n.remote(), b"public").is_some(), !revoked);
        // `MailboxId` prints four bytes by design (not a leak); the whole value
        // never appears.
        let watched = [
            Watched::bytes("mailbox of N", mailbox.as_bytes()),
            identifiers_of("N", &n),
            identifiers_of("Bob", &bob),
        ];
        capture.assert_prints_none_of(&watched);
        for entry in capture.entries() {
            assert!(
                !entry.target.contains("grant_confirm")
                    && !entry.target.contains("grants::gate")
                    && !entry.target.contains("grants::receive"),
                "{}: {}",
                entry.target,
                entry.text
            );
        }
    }
}
