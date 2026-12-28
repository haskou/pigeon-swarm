// SPDX-License-Identifier: AGPL-3.0-only
//! Write grants on real profiles (ADR 0021 section 2.5): which grant goes out
//! with a message, which arrives and is stored, and what the inbox hands out.
//! Real `SQLCipher` files, real libsignal sessions, real signed records, real
//! mailbox keys; the only double is the directory connection, as in the other
//! tests of the sessions.
//!
//! The receive gate is shown twice: end to end where a real scene reaches the
//! step (a first message bound to a `0x01` record), and on
//! `Profile::keep_received_grant` with real devices and real grants where no
//! honest scene can make one step fail alone (a sender the held list does not
//! list, an own-device session). Each of those has its control: the same call
//! with that one input put right stores the grant.

use crate::identifiers::DeviceId as SdkDeviceId;
use crate::size_class::SizeClass as SdkSizeClass;
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    session::provenance::SessionProvenance,
    write_grant::{ReceivedWriteGrant, WriteGrant},
};
use pigeon_store::received_grants;

use super::{
    confirmation::{alices_devices, alices_list, held_list_bytes, serve_list},
    revoked_support::{id_reuse_list, key_of, learn},
    *,
};
use crate::profile::sessions::first_message::tests::sessions::open_or_link;
use crate::test_network::network;
use crate::{
    error::GrantRefusal,
    linking::InboxOutcome,
    port::DirectoryNode,
    profile::{devices::grants::gate::GrantSource, directory::address::sender_address},
};

/// `party` makes its mailbox in `name`, registered at the test node: the mailbox it grants and
/// the network it is in.
pub(super) fn with_mailbox(party: &Party, name: &[u8]) {
    party
        .profile
        .vault
        .create_mailbox(&party.profile.database, &network(name), &TestClock)
        .unwrap();
    crate::profile::test_mailboxes::register_at_the_test_node(&party.profile, &network(name));
}

/// `from` accepts `peer` and seals a grant-only message for each active device of the list it holds
/// of it.
pub(super) async fn accept_and_seal(
    from: &Party,
    peer: &mut Party,
) -> Vec<(SdkDeviceId, Result<Vec<u8>, SdkError>)> {
    let handle = from.profile.device_account().unwrap();
    let peer_id = peer.account_id();
    from.profile.accept_request_for_a_test(&peer_id);
    let held = from.profile.read_contact(&peer_id).unwrap().unwrap();
    let mut sealed = Vec::new();
    for (device, _key) in held.contact.device_list_crypto().devices().active() {
        let device = SdkDeviceId::from_crypto(device);
        let blob = from
            .profile
            .seal_grant_only_for_device(
                &handle,
                &mut peer.served,
                &peer_id,
                device,
                &from.profile.use_for_tests(b"public"),
                SdkSizeClass::MailboxPut,
                clock(),
                None,
            )
            .await;
        sealed.push((device, blob));
    }
    sealed
}

/// The registration version of the grant `owner` holds from `sender`'s device
/// in `name`, or `None`.
pub(super) fn held_grant(owner: &Party, sender: &RemoteDevice, name: &[u8]) -> Option<u64> {
    received_grants::held_version(
        &owner.profile.database,
        &sender_address(sender.account_id(), sender.key()),
        &network(name),
    )
    .unwrap()
}

/// A grant as `pigeon_crypto::write_grant` reads it off the wire: the mailbox
/// `[7; 32]` in `name` at registration version 1.
pub(super) fn received_grant(name: &[u8]) -> ReceivedWriteGrant {
    received_grant_of_version(name, 1)
}

/// The same of the registration `version` of the mailbox.
pub(super) fn received_grant_of_version(name: &[u8], version: u64) -> ReceivedWriteGrant {
    let mut record = vec![1, u8::try_from(name.len()).unwrap()];
    record.extend_from_slice(name);
    record.extend_from_slice(&[7_u8; 32]);
    record.extend_from_slice(&[9_u8; 32]);
    record.extend_from_slice(&version.to_be_bytes());
    crate::grant_node::append_node_for_tests(&mut record, 1);
    WriteGrant::parse(&record).unwrap()
}

/// `owner` may grant its mailbox in `public` to `peer`: it has the mailbox and
/// `peer` is an accepted correspondent.
pub(super) fn may_grant(owner: &Party, peer: &Party) {
    with_mailbox(owner, b"public");
    owner.profile.accept_request_for_a_test(&peer.account_id());
}

/// `from` seals a grant-only message of its mailbox in `public` for `to`'s
/// device, through `to.served`.
pub(super) async fn grant_only(from: &Party, to: &mut Party) -> Result<Vec<u8>, SdkError> {
    from.holds_the_contact(to);
    let (peer, device_id) = (to.account_id(), to.account.device_id());
    grant_only_through(from, &mut to.served, &peer, device_id).await
}

/// As [`grant_only`], for device `device_id` of `peer`, through `directory`.
pub(super) async fn grant_only_through<N: DirectoryNode>(
    from: &Party,
    directory: &mut DirectoryClient<N>,
    peer: &AccountId,
    device_id: DeviceId,
) -> Result<Vec<u8>, SdkError> {
    grant_only_in(from, directory, peer, device_id, &public()).await
}

/// As [`grant_only_through`], for the mailbox `from` has in `network`.
async fn grant_only_in<N: DirectoryNode>(
    from: &Party,
    directory: &mut DirectoryClient<N>,
    peer: &AccountId,
    device_id: DeviceId,
    network: &NetworkId,
) -> Result<Vec<u8>, SdkError> {
    let handle = from.profile.device_account().unwrap();
    from.profile
        .seal_grant_only_for_device(
            &handle,
            directory,
            peer,
            SdkDeviceId::from_crypto(device_id),
            &crate::profile::UseOfNetwork::not_asked_for_tests(network.as_bytes()),
            SdkSizeClass::MailboxPut,
            clock(),
            None,
        )
        .await
}

/// Alice and Bob, each with a mailbox in `public` and each the other's
/// accepted correspondent, after Alice's first message (which carried her
/// grant) and Bob's confirmed reply (which carried his). Returns Bob's reply,
/// not opened yet.
async fn correspondents_after_a_reply() -> (Party, Party, Vec<u8>) {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    for (owner, other) in [(&alice, &bob), (&bob, &alice)] {
        with_mailbox(owner, b"public");
        owner
            .profile
            .add_correspondent_crypto(&other.account_id())
            .unwrap();
    }
    let first = send(&alice, &mut bob, b"hello bob").await.unwrap();
    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"hello bob");
    let reply = send(&bob, &mut alice, b"hello alice").await.unwrap();
    (alice, bob, reply)
}

mod ended_network;
pub(super) mod held_grant_confirmation;
mod text_limit;

// The receive gate.

#[tokio::test]
async fn a_grant_in_a_first_message_at_0x01_is_stripped_and_not_stored() {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    with_mailbox(&alice, b"public");
    with_mailbox(&bob, b"public");
    alice
        .profile
        .add_correspondent_crypto(&bob.account_id())
        .unwrap();
    // Bob holds Alice's records already, so her device is the held holder of
    // its id: of the gate, only the `0x01` record refuses the grant.
    learn(&bob, &alice, &alice.device_list).unwrap();

    let first = send(&alice, &mut bob, b"hello bob").await.unwrap();
    let opened = open(&bob, &first).unwrap();

    assert_eq!(opened.as_slice(), b"hello bob");
    assert_eq!(bob.row_for(&alice).unwrap()[0], BOUND_NOT_CONFIRMED);
    assert_eq!(held_grant(&bob, &alice.remote(), b"public"), None);

    // The control: the first message did carry the grant. Once Bob's reply
    // confirmed his record (R3), Alice's next message carries it again and Bob
    // stores it.
    let reply = send(&bob, &mut alice, b"hello alice").await.unwrap();
    assert_eq!(open(&alice, &reply).unwrap().as_slice(), b"hello alice");
    let next = send(&alice, &mut bob, b"again").await.unwrap();
    assert_eq!(open(&bob, &next).unwrap().as_slice(), b"again");
    assert_eq!(held_grant(&bob, &alice.remote(), b"public"), Some(1));
}

/// Bob, with a mailbox in `public`, and Alice's device as the source of a
/// message on a `0x02` record whose held holder is that device and whose
/// sender lists `public`: the inputs of `keep_received_grant` that store.
async fn gate_scene() -> (Party, Party) {
    let alice = party("alice", 3).await;
    let bob = party("bob", 3).await;
    with_mailbox(&bob, b"public");
    (alice, bob)
}

#[tokio::test]
async fn a_grant_from_a_device_the_held_list_does_not_list_active_is_not_stored() {
    let (alice, bob) = gate_scene().await;
    let carol = party("carol", 0).await;
    let sender = alice.remote();
    let networks = [public()];
    let grant = received_grant(b"public");

    for held_holder in [None, Some(&carol.remote())] {
        let source = GrantSource {
            held_holder,
            sender: &sender,
            sender_networks: &networks,
        };
        bob.profile.keep_received_grant(&source, &grant);
        assert_eq!(held_grant(&bob, &sender, b"public"), None);
    }
    // The control: the held holder is the sender, and the grant is stored.
    let source = GrantSource {
        held_holder: Some(&sender),
        sender: &sender,
        sender_networks: &networks,
    };
    bob.profile.keep_received_grant(&source, &grant);
    assert_eq!(held_grant(&bob, &sender, b"public"), Some(1));
}

#[tokio::test]
async fn a_grant_of_a_revoked_holder_of_the_same_device_id_is_not_used_and_is_deleted() {
    let (alice, bob) = gate_scene().await;
    let old_holder = alice.remote();
    let networks = [public()];
    let source = GrantSource {
        held_holder: Some(&old_holder),
        sender: &old_holder,
        sender_networks: &networks,
    };
    bob.profile
        .keep_received_grant(&source, &received_grant(b"public"));
    // The control: the holder the grant came from is used.
    assert_eq!(held_grant(&bob, &old_holder, b"public"), Some(1));
    assert!(
        bob.profile
            .held_grant(&old_holder, &network(b"public"))
            .unwrap()
            .is_some()
    );

    // The device id is taken by a newer device and the old key is revoked.
    let (reused, newcomer) = id_reuse_list(&alice, FIRST_VERSION + 1);
    let stored = learn(&bob, &alice, &reused).unwrap();
    let new_holder = stored
        .device_list_crypto()
        .active_device(alice.account.device_id())
        .unwrap();
    assert_eq!(*new_holder.key(), newcomer);

    // The grant is bound to the key of its holder, not to the device id: the
    // new holder of the id has none, so a send to it goes by the intro queue.
    assert_eq!(held_grant(&bob, &new_holder, b"public"), None);
    assert!(
        bob.profile
            .held_grant(&new_holder, &network(b"public"))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        held_grant(&bob, &old_holder, b"public"),
        None,
        "the revocation deleted the grant under the key it came from (point 6.5)"
    );
}

#[tokio::test]
async fn a_grant_for_a_network_the_sender_does_not_list_is_not_stored() {
    let (alice, bob) = gate_scene().await;
    let sender = alice.remote();
    let grant = received_grant(b"public");

    for networks in [vec![], vec![network(b"private")]] {
        let source = GrantSource {
            held_holder: Some(&sender),
            sender: &sender,
            sender_networks: &networks,
        };
        bob.profile.keep_received_grant(&source, &grant);
        assert_eq!(held_grant(&bob, &sender, b"public"), None);
    }
    // The control: the sender lists the network.
    let networks = [network(b"private"), public()];
    let source = GrantSource {
        held_holder: Some(&sender),
        sender: &sender,
        sender_networks: &networks,
    };
    bob.profile.keep_received_grant(&source, &grant);
    assert_eq!(held_grant(&bob, &sender, b"public"), Some(1));
}

#[tokio::test]
async fn a_grant_for_a_network_this_device_is_not_in_is_not_stored() {
    let (alice, bob) = gate_scene().await;
    let sender = alice.remote();
    let networks = [network(b"private"), public()];
    let source = GrantSource {
        held_holder: Some(&sender),
        sender: &sender,
        sender_networks: &networks,
    };
    let grant = received_grant(b"private");

    bob.profile.keep_received_grant(&source, &grant);
    assert_eq!(held_grant(&bob, &sender, b"private"), None);

    // The control: once Bob has a mailbox there, the same grant is stored.
    with_mailbox(&bob, b"private");
    bob.profile.keep_received_grant(&source, &grant);
    assert_eq!(held_grant(&bob, &sender, b"private"), Some(1));
}

#[tokio::test]
async fn a_grant_on_an_own_device_session_is_not_stored() {
    let (_alice, bob) = gate_scene().await;
    let own = bob.remote();
    let networks = [public()];
    let source = GrantSource {
        held_holder: Some(&own),
        sender: &own,
        sender_networks: &networks,
    };

    bob.profile
        .keep_received_grant(&source, &received_grant(b"public"));

    assert_eq!(held_grant(&bob, &own, b"public"), None);
}

#[tokio::test]
async fn a_grant_on_a_bound_record_that_is_not_confirmed_is_not_stored() {
    let (alice, bob) = gate_scene().await;
    let sender = alice.remote();
    let networks = [public()];
    let source = GrantSource {
        held_holder: Some(&sender),
        sender: &sender,
        sender_networks: &networks,
    };
    let grant = received_grant(b"public");

    // Row G2 holds a grant in memory for the receive-side R3; it never stores.
    drop(
        bob.profile
            .receive_grant(SessionProvenance::BoundNotConfirmed, &source, grant),
    );
    assert_eq!(held_grant(&bob, &sender, b"public"), None);
}

// The send gate and the accepted correspondents.

#[tokio::test]
async fn a_stranger_whose_first_message_was_never_answered_receives_no_grant() {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    with_mailbox(&alice, b"public");
    with_mailbox(&bob, b"public");
    let first = send(&alice, &mut bob, b"hello bob").await.unwrap();
    open(&bob, &first).unwrap();

    // Bob's device seals a reply, but Bob never accepted Alice: no grant.
    let reply = send(&bob, &mut alice, b"a reply").await.unwrap();
    assert_eq!(open(&alice, &reply).unwrap().as_slice(), b"a reply");
    assert_eq!(held_grant(&alice, &bob.remote(), b"public"), None);

    // The control: once Alice is accepted, the next message carries Bob's
    // grant and Alice stores it.
    bob.profile.accept_request_for_a_test(&alice.account_id());
    let next = send(&bob, &mut alice, b"accepted").await.unwrap();
    assert_eq!(open(&alice, &next).unwrap().as_slice(), b"accepted");
    assert_eq!(held_grant(&alice, &bob.remote(), b"public"), Some(1));
}

#[tokio::test]
async fn a_received_stranger_first_message_adds_no_correspondent() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let first = send(&alice, &mut bob, b"hello bob").await.unwrap();

    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"hello bob");

    assert!(
        !bob.profile
            .is_correspondent_crypto(&alice.account_id())
            .unwrap()
    );
    // The sender of the message did not become one either.
    assert!(
        !alice
            .profile
            .is_correspondent_crypto(&bob.account_id())
            .unwrap()
    );
    bob.profile.accept_request_for_a_test(&alice.account_id());
    assert!(
        bob.profile
            .is_correspondent_crypto(&alice.account_id())
            .unwrap()
    );
}

/// What the acceptance sealed for device `id`.
fn sealed_for(
    sealed: &[(DeviceId, Result<Vec<u8>, SdkError>)],
    id: u8,
) -> &Result<Vec<u8>, SdkError> {
    &sealed
        .iter()
        .find(|(device_id, _)| device_id.get() == id)
        .expect("a seal for the device")
        .1
}

/// A device key that sorts below `than`, so `than` keeps the id they share.
fn smaller_key(than: &DeviceAuthPublicKey) -> DeviceAuthPublicKey {
    loop {
        let candidate = pigeon_crypto::mothers::device_auth_public_key();
        if candidate.serialize() < than.serialize() {
            return candidate;
        }
    }
}

/// Alice's list at version 2: her own device (id 1, active), a standby key
/// under id 1, a second active device (id 2) and a revoked one (id 3). The
/// node serves it, and Bob holds it. Alice has a mailbox in `public`, and
/// Bob, who has one too, then accepts Alice: the grant-only seals of the
/// acceptance, by device id.
async fn bob_accepts_alice_with_a_mixed_list()
-> (Party, Party, Vec<(DeviceId, Result<Vec<u8>, SdkError>)>) {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    with_mailbox(&alice, b"public");
    with_mailbox(&bob, b"public");
    let first = send(&alice, &mut bob, b"hello bob").await.unwrap();
    open(&bob, &first).unwrap();

    let own = key_of(&alice);
    let mut standby = DeviceSet::new();
    standby
        .add(alice.account.device_id(), smaller_key(&own))
        .unwrap();
    let mut devices = alices_devices(&alice).merge(&standby).unwrap();
    let second = pigeon_crypto::mothers::device_auth_public_key();
    devices.add(DeviceId::new(2).unwrap(), second).unwrap();
    let revoked = pigeon_crypto::mothers::device_auth_public_key();
    devices.add(DeviceId::new(3).unwrap(), revoked).unwrap();
    devices.revoke(&revoked).unwrap();
    let list = alices_list(&alice, FIRST_VERSION + 1, &devices);
    learn(&bob, &alice, &list).unwrap();
    serve_list(&mut alice, list).await;

    let sealed = accept_and_seal(&bob, &mut alice).await;
    let sealed = sealed
        .into_iter()
        .map(|(id, sealed)| (id.to_crypto(), sealed))
        .collect();
    (alice, bob, sealed)
}

#[tokio::test]
async fn accepting_a_correspondent_sends_a_grant_only_to_each_active_device_only() {
    let (alice, bob, sealed) = bob_accepts_alice_with_a_mixed_list().await;

    assert!(
        bob.profile
            .is_correspondent_crypto(&alice.account_id())
            .unwrap()
    );
    let mut ids: Vec<u8> = sealed.iter().map(|(id, _)| id.get()).collect();
    ids.sort_unstable();
    assert_eq!(ids, vec![1, 2], "the two active devices, each once");
    // Device 2 has no bundle at the node: its seal fails alone.
    assert!(sealed_for(&sealed, 2).is_err());
    let control = sealed_for(&sealed, 1).as_ref().unwrap();
    assert!(matches!(
        open_or_link(&alice, control).await,
        InboxOutcome::Control
    ));
    assert_eq!(held_grant(&alice, &bob.remote(), b"public"), Some(1));
}

#[tokio::test]
async fn a_standby_or_revoked_device_gets_no_grant() {
    let (alice, _bob, sealed) = bob_accepts_alice_with_a_mixed_list().await;

    // Nothing for id 3, whose only key is revoked, and one seal for id 1,
    // which went to its active key, not to the standby key under it.
    assert!(sealed.iter().all(|(id, _)| id.get() != 3));
    let for_id_one: Vec<_> = sealed.iter().filter(|(id, _)| id.get() == 1).collect();
    assert_eq!(for_id_one.len(), 1);
    let control = for_id_one[0].1.as_ref().unwrap();
    assert!(matches!(
        open_or_link(&alice, control).await,
        InboxOutcome::Control
    ));
}

#[tokio::test]
async fn a_session_that_is_not_send_ready_seals_no_grant() {
    // Bob's record of Alice is `0x01` and the node serves only a list older
    // than the one he holds, so nothing may confirm it (rule R3).
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    with_mailbox(&bob, b"public");
    bob.profile.accept_request_for_a_test(&alice.account_id());
    let newer = alices_list(&alice, FIRST_VERSION + 1, &alices_devices(&alice));
    learn(&bob, &alice, &newer).unwrap();
    let row_before = bob.row_for(&alice).unwrap();
    let list_before = held_list_bytes(&bob, &alice);

    let refused = grant_only(&bob, &mut alice).await;

    assert!(
        matches!(refused, Err(SdkError::SessionNotConfirmed)),
        "{refused:?}"
    );
    assert!(bob.row_for(&alice).unwrap() == row_before, "still 0x01");
    assert_eq!(held_list_bytes(&bob, &alice), list_before);
}

#[tokio::test]
async fn an_intro_fallback_from_a_stranger_gets_no_answer() {
    // Alice wrote to Bob; Bob never accepted her. The answer to her message
    // would be a grant-only message: it is refused before anything moves.
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    with_mailbox(&bob, b"public");
    let row_before = bob.row_for(&alice).unwrap();
    let requests_before = requests_made(&alice.served);

    let refused = grant_only(&bob, &mut alice).await;

    assert!(
        matches!(
            refused,
            Err(SdkError::GrantNotSent(GrantRefusal::NotACorrespondent))
        ),
        "{refused:?}"
    );
    assert!(bob.row_for(&alice).unwrap() == row_before, "still 0x01");
    assert_eq!(
        requests_made(&alice.served),
        requests_before,
        "nothing fetched"
    );
}

#[tokio::test]
async fn a_grant_only_message_without_an_own_mailbox_in_the_network_is_refused() {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    bob.profile.accept_request_for_a_test(&alice.account_id());
    let network = crate::NetworkId::from_proto(public());
    bob.profile.end_network(&network, false).unwrap();
    let requests_before = requests_made(&alice.served);

    let refused = grant_only(&bob, &mut alice).await;

    assert!(matches!(
        refused,
        Err(SdkError::GrantNotSent(GrantRefusal::NoOwnMailbox))
    ));
    assert_eq!(bob.row_for(&alice).unwrap()[0], BOUND_NOT_CONFIRMED);
    // The refusal comes before the send path: no R3 fetch, so no promotion.
    assert_eq!(
        requests_made(&alice.served),
        requests_before,
        "nothing fetched"
    );
}

#[tokio::test]
async fn a_grant_only_message_for_a_network_the_peer_does_not_list_is_refused() {
    let (mut alice, bob, reply) = correspondents_after_a_reply().await;
    open(&alice, &reply).unwrap();
    // Bob is in a private network too, so the own-mailbox half of the gate
    // passes; the identity document of Alice that Bob holds lists `public` only.
    with_mailbox(&bob, b"private");
    let held = bob.profile.read_contact(&alice.account_id()).unwrap();
    assert!(held.is_some(), "Bob holds Alice's records");
    let row_before = bob.row_for(&alice).unwrap();
    let requests_before = requests_made(&alice.served);
    let (peer, device_id) = (alice.account_id(), alice.account.device_id());

    let refused = grant_only_in(
        &bob,
        &mut alice.served,
        &peer,
        device_id,
        &network(b"private"),
    )
    .await;

    assert!(
        matches!(
            refused,
            Err(SdkError::GrantNotSent(GrantRefusal::NetworkNotListed))
        ),
        "{refused:?}"
    );
    assert!(
        bob.row_for(&alice).unwrap() == row_before,
        "session unchanged"
    );
    assert_eq!(
        requests_made(&alice.served),
        requests_before,
        "nothing fetched"
    );

    // The control: the same call for the network Alice lists seals.
    assert!(grant_only(&bob, &mut alice).await.is_ok());
}

// The strip.

#[tokio::test]
async fn the_opened_message_holds_the_text_only() {
    let (alice, bob, reply) = correspondents_after_a_reply().await;

    let opened = open_or_link(&alice, &reply).await;

    let InboxOutcome::Message(text, _sender) = opened else {
        panic!("a message was expected");
    };
    assert_eq!(
        text.as_slice(),
        b"hello alice",
        "the text, and no grant byte"
    );
    assert_eq!(held_grant(&alice, &bob.remote(), b"public"), Some(1));
    // Alice's first message carried her grant to Bob's `0x01` record: dropped.
    assert_eq!(held_grant(&bob, &alice.remote(), b"public"), None);
}

#[tokio::test]
async fn a_grant_only_message_yields_no_user_message() {
    let (mut alice, bob, reply) = correspondents_after_a_reply().await;
    open(&alice, &reply).unwrap();

    let control = grant_only(&bob, &mut alice).await.unwrap();

    assert!(matches!(
        *open(&alice, &control).unwrap(),
        Received::Control
    ));
    assert_eq!(held_grant(&alice, &bob.remote(), b"public"), Some(1));
}

/// A grant as [`received_grant`] makes it, whose node field is `node`.
fn received_grant_naming(node: &[u8]) -> ReceivedWriteGrant {
    let mut record = vec![1, 6];
    record.extend_from_slice(b"public");
    record.extend_from_slice(&[7_u8; 32]);
    record.extend_from_slice(&[9_u8; 32]);
    record.extend_from_slice(&1_u64.to_be_bytes());
    record.push(u8::try_from(node.len()).unwrap());
    record.extend_from_slice(node);
    WriteGrant::parse(&record).unwrap()
}

/// Killer: a grant whose node is no canonical address is "held" for the answer token, so a
/// control message that carries one mints no W10 answer (two devices that each send such a
/// grant would otherwise answer each other for ever), and the gate does not store it. The
/// control: a grant with a canonical node, not held yet, is new.
#[tokio::test]
async fn a_grant_with_a_node_that_is_not_canonical_mints_no_answer_and_is_not_stored() {
    let alice = party("alice", 3).await;
    let bob = party("bob", 3).await;
    let sender = bob.remote();
    let bad = received_grant_naming(b"node-a");

    assert!(
        alice.profile.holds_grant_of(&sender, Some(&bad)),
        "nothing new comes of it"
    );
    assert!(
        !alice
            .profile
            .holds_grant_of(&sender, Some(&received_grant(b"public"))),
        "control: a canonical grant not held yet is new"
    );

    let networks = [public()];
    alice.profile.keep_received_grant(
        &GrantSource {
            held_holder: Some(&sender),
            sender: &sender,
            sender_networks: &networks,
        },
        &bad,
    );
    assert_eq!(held_grant(&alice, &sender, b"public"), None, "not stored");
}
