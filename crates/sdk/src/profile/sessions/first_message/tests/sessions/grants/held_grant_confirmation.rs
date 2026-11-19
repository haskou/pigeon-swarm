// SPDX-License-Identifier: AGPL-3.0-only
//! A grant that arrives on a `0x01` record is kept only after one receive-side
//! R3 (spec section 4.5.5, "Rules for sending and accepting a grant"; ADR 0021
//! section 2.5; card PS-1307, holder SL-HOLD-PS1307, tests T1 to T15). Real
//! `SQLCipher` files, real libsignal sessions, real signed lists and real
//! grants; the only double is the directory connection, which serves what a
//! node would and counts what is asked of it.
//!
//! The scene: Alice's account has two devices, the existing one (device 1) and
//! the device N that was just linked (device 2). Bob accepted Alice and holds her
//! list from before the linking, so N is not in it. N sends Bob its first
//! message, which carries the grant of N's mailbox, and Bob opens it on a `0x01`
//! record: the grant leaves the open as a `HeldGrant` and the confirmation
//! (`device_send/grant_confirm.rs`) decides.

use std::{
    fmt::Write as _,
    sync::{Arc, Mutex},
};

use crate::mailbox_vault::MailboxVault as _;
use pigeon_crypto::write_grant::ReceivedWriteGrant;
use pigeon_net::directory::{DirectoryResponse, ErrorCode};
use pigeon_store::correspondents;
use tracing::{Event, Metadata, field::Visit, span};

use super::{
    super::{
        confirmation::{alices_devices, held_list_bytes, serve_list},
        own_support::{Siblings, both, list_of, revoking, siblings},
        revoked_support::{id_reuse_list, key_of, learn, standby_list},
    },
    *,
};
use crate::{
    directory::DirectoryClient,
    profile::devices::grants::{
        gate::{Held, HeldGrant},
        receive::HeldGrantConfirmer,
    },
    scripted::{MemoryDirectory, ScriptedNode},
};

/// `true` when `$ty` implements `$bound` (the probe of `messenger/tests.rs`).
macro_rules! implements {
    ($ty:ty: $bound:path) => {{
        #[allow(dead_code)]
        trait Otherwise {
            const IMPLEMENTED: bool = false;
        }
        impl<T: ?Sized> Otherwise for T {}
        struct Probe<T: ?Sized>(std::marker::PhantomData<T>);
        #[allow(dead_code)]
        impl<T: ?Sized + $bound> Probe<T> {
            const IMPLEMENTED: bool = true;
        }
        <Probe<$ty>>::IMPLEMENTED
    }};
}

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
    bob.profile.add_correspondent(&n.account_id()).unwrap();
    may_grant(&n, &bob);
    let first = send(&n, &mut bob, b"hello from the new device")
        .await
        .unwrap();
    Linked { one, n, bob, first }
}

/// `bob` opens `blob` with a fresh inbox, the way the receiver does, and gets
/// the grant it held back.
fn opens_holding(bob: &Party, sealed: &[u8]) -> (Received, Option<HeldGrant>) {
    let (received, held) = bob
        .profile
        .inbox(clock())
        .open_from(&bob.account, sealed, BlobSource::Mailbox)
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
        .confirm(&bob.profile, (&bob.account, &clock()), held)
        .await;
}

/// A directory that serves `list` as the `DeviceList` of any account.
async fn serving(list: Vec<u8>) -> DirectoryClient<MemoryDirectory> {
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    directory
        .publish_record(
            pigeon_net::directory::RecordKind::DeviceList,
            list,
            crate::port::SendPermit::for_test(),
        )
        .await
        .unwrap();
    directory
}

/// How many `DeviceList` fetches `directory` saw.
fn list_fetches(directory: &DirectoryClient<MemoryDirectory>) -> usize {
    directory
        .node()
        .requests
        .iter()
        .filter(|request| {
            matches!(
                request,
                DirectoryRequest::FetchRecord {
                    kind: RecordKind::DeviceList,
                    ..
                }
            )
        })
        .count()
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

// T1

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
    let asked = list_fetches(&n.served);
    confirms(&bob, &mut n.served, held.unwrap()).await;

    assert_eq!(list_fetches(&n.served) - asked, 1, "one fetch");
    assert_eq!(held_grant(&bob, &n.remote(), b"public"), Some(1));
    assert_eq!(bob.row_for(&n).unwrap()[0], SEND_READY);
    assert_eq!(held_list_bytes(&bob, &n), attached, "the same list, kept");
    let contact = bob.profile.contact(&n.account_id()).unwrap().unwrap();
    assert!(
        contact
            .device_list()
            .active_device(n.account.device_id())
            .is_some()
    );
}

// T2, T9

#[tokio::test]
async fn a_stranger_causes_no_fetch() {
    let Linked { one, n, bob, first } = the_new_device_wrote_first().await;
    // Carol holds Alice's list and has a mailbox, but never accepted Alice's
    // account; N accepted her, so its message carries the grant.
    let mut carol = party("carol", 3).await;
    learn(&carol, &n, &one.device_list).unwrap();
    with_mailbox(&carol, b"public");
    n.profile.add_correspondent(&carol.account_id()).unwrap();
    let first_to_carol = send(&n, &mut carol, b"hello carol").await.unwrap();
    let asked = list_fetches(&n.served);

    let (received, held) = opens_holding(&carol, &first_to_carol);

    assert_eq!(received.as_slice(), b"hello carol");
    assert!(held.is_none(), "a stranger's grant is not even held");
    assert_eq!(list_fetches(&n.served), asked, "no fetch");
    bob_kept_nothing(&carol, &n);
    // The control: the same sender to an accepted correspondent is held.
    let (_received, held) = opens_holding(&bob, &first);
    assert!(held.is_some());
}

/// Bob, who accepted `peer`'s account and has a mailbox in `public`.
fn correspondent_with_a_mailbox(bob: &Party, peer: &Party) {
    with_mailbox(bob, b"public");
    bob.profile.add_correspondent(&peer.account_id()).unwrap();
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
    correspondents::add(&bob.profile.database, &bob.account_id()).unwrap();
    assert!(!holds_for(&bob, &own, &networks, b"public"), "own account");

    // (c) The network is not one the sender's `IdentityDoc` lists.
    assert!(!holds_for(&bob, &sender, &[network(b"private")], b"public"));

    // (d) Bob has no mailbox in the network the grant is for.
    let both_networks = [public(), network(b"private")];
    assert!(!holds_for(&bob, &sender, &both_networks, b"private"));
    with_mailbox(&bob, b"private");
    assert!(holds_for(&bob, &sender, &both_networks, b"private"));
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
    let mut name = String::from("correspondent.v1.");
    for byte in alice.account_id().as_bytes() {
        write!(name, "{byte:02x}").unwrap();
    }
    bob.profile.database.put(&name, &[2]).unwrap();
    assert!(!holds_for(&bob, &sender, &networks, b"public"));

    // The control: the store's own record.
    bob.profile.database.put(&name, &[1]).unwrap();
    assert!(holds_for(&bob, &sender, &networks, b"public"));
}

// T3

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

    assert_eq!(list_fetches(&directory), 1);
    assert_eq!(held_grant(&bob, &n.remote(), b"public"), None);
    assert_eq!(held_list_bytes(&bob, &n), list, "what the answer taught");
    (n, bob)
}

#[tokio::test]
async fn a_list_that_revokes_the_sender_drops_the_grant_and_deletes_its_row() {
    let (n, bob) = a_served_list_drops_the_grant(|one, n| {
        let mut devices = both(one, n);
        devices.revoke(&key_of(n)).unwrap();
        list_of(n, 3, &devices)
    })
    .await;

    assert!(
        bob.row_for(&n).is_none(),
        "the revoked key's row is deleted"
    );
}

#[tokio::test]
async fn a_list_that_makes_the_sender_a_standby_key_drops_the_grant() {
    let (n, bob) = a_served_list_drops_the_grant(|_, n| standby_list(n, 3)).await;

    assert_eq!(bob.row_for(&n).unwrap()[0], BOUND_NOT_CONFIRMED);
}

#[tokio::test]
async fn a_list_that_gives_the_id_to_another_key_drops_the_grant() {
    let (_n, _bob) = a_served_list_drops_the_grant(|_, n| id_reuse_list(n, 3).0).await;
}

// T4, T5, T6

#[tokio::test]
async fn an_older_served_list_keeps_no_grant() {
    let Linked { n, bob, first, .. } = the_new_device_wrote_first().await;
    let (_received, held) = opens_holding(&bob, &first);
    let attached = held_list_bytes(&bob, &n);
    let mut directory = serving(alices_list_v1(&n)).await;

    confirms(&bob, &mut directory, held.unwrap()).await;

    assert_eq!(list_fetches(&directory), 1);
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

    assert_eq!(list_fetches(&directory), 1);
    bob_kept_nothing(&bob, &n);
}

/// A fork of a list that already names the sender: the one case where the
/// equivocation, not a missing holder, is what refuses (H14).
#[tokio::test]
async fn a_fork_of_a_held_list_that_names_the_sender_keeps_no_grant() {
    let Linked { one, n, bob, first } = the_new_device_wrote_first().await;
    let (_received, held) = opens_holding(&bob, &first);
    // Bob learns the list of version 3 that names N and a third device; the
    // record stays `0x01`.
    let third = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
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

    assert_eq!(list_fetches(&directory), 1);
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

// T7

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
    assert_eq!(list_fetches(&counting), 0, "the device was tried");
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

#[tokio::test]
async fn a_poisoned_tried_set_fetches_nothing() {
    let Linked {
        mut n, bob, first, ..
    } = the_new_device_wrote_first().await;
    let (_received, held) = opens_holding(&bob, &first);
    bob.profile.lists_fetched.poison_for_a_test();
    let asked = list_fetches(&n.served);

    confirms(&bob, &mut n.served, held.unwrap()).await;

    assert_eq!(list_fetches(&n.served), asked, "no node is asked");
    bob_kept_nothing(&bob, &n);
}

// T8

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
        .accept_contact(&two.account_id(), &doc, &one.device_list)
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

    assert_eq!(list_fetches(&directory), 2, "one fetch per device address");
    for device in [&two, &three] {
        assert_eq!(held_grant(&bob, &device.remote(), b"public"), Some(1));
        assert_eq!(bob.row_for(device).unwrap()[0], SEND_READY);
    }
}

// T10

/// On a `0x02` record the receive gate judges the grant at once and nothing is
/// held for a fetch (H2): the grant of N's established message is stored by the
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

// T11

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
    let asked = list_fetches(&n.served);

    let (received, held) = opens_holding(&bob, &established);

    assert_eq!(received.as_slice(), b"an established message");
    assert!(held.is_some(), "the established message carries the grant");
    confirms(&bob, &mut n.served, held.unwrap()).await;
    assert_eq!(list_fetches(&n.served) - asked, 1, "one fetch");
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
    let asked = list_fetches(&n.served);

    send(&bob, &mut n, b"a reply").await.unwrap();

    assert_eq!(
        list_fetches(&n.served) - asked,
        1,
        "the receive fetch did not count as the first-send fetch of the open"
    );
}

// T12

#[tokio::test]
async fn a_record_another_handle_promoted_before_the_confirm_keeps_no_grant() {
    let Linked {
        mut n, bob, first, ..
    } = the_new_device_wrote_first().await;
    let (_received, held) = opens_holding(&bob, &first);
    // A send of Bob to N confirms the record by its own R3.
    send(&bob, &mut n, b"a reply").await.unwrap();
    assert_eq!(bob.row_for(&n).unwrap()[0], SEND_READY);
    let asked = list_fetches(&n.served);

    confirms(&bob, &mut n.served, held.unwrap()).await;

    assert_eq!(list_fetches(&n.served), asked, "nothing to confirm");
    assert_eq!(held_grant(&bob, &n.remote(), b"public"), None);
}

// T14

#[tokio::test]
async fn the_public_open_or_link_path_keeps_no_bound_record_grant_and_fetches_nothing() {
    let Linked { n, bob, first, .. } = the_new_device_wrote_first().await;
    let asked = list_fetches(&n.served);

    let opened = open_or_link(&bob, &first).await;

    assert!(matches!(opened, InboxOutcome::UnconfirmedMessage(_)));
    assert_eq!(list_fetches(&n.served), asked);
    bob_kept_nothing(&bob, &n);
}

// T15

/// Whatever tracing events a test makes: the target and the text of each.
#[derive(Clone, Default)]
pub(in crate::profile::sessions::first_message::tests) struct Events(
    pub(in crate::profile::sessions::first_message::tests) Arc<Mutex<Vec<(String, String)>>>,
);

struct FieldText<'text>(&'text mut String);

impl Visit for FieldText<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        write!(self.0, "{}={value:?} ", field.name()).unwrap();
    }
}

impl tracing::Subscriber for Events {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut text = String::new();
        event.record(&mut FieldText(&mut text));
        let target = event.metadata().target().to_owned();
        self.0.lock().unwrap().push((target, text));
    }
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

#[test]
fn the_held_grant_has_no_way_to_be_copied_shown_or_written() {
    fn zeroizes_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    // The grant inside it wipes itself, and so does everything under it; the
    // binding of the field types to `ReceivedWriteGrant` is in
    // `devices/grants/gate/tests.rs`, which sees the fields.
    fn sender_of(held: &HeldGrant) -> &RemoteDevice {
        held.sender()
    }
    zeroizes_on_drop::<ReceivedWriteGrant>();
    let _ = sender_of;
    assert!(!implements!(HeldGrant: std::fmt::Debug));
    assert!(!implements!(HeldGrant: std::fmt::Display));
    assert!(!implements!(HeldGrant: Clone));
    // `serde` is no dependency of this crate (`messenger.rs`), so no `Serialize`
    // can exist for it.
}

#[tokio::test]
async fn the_hold_and_the_keep_log_nothing_and_name_no_mailbox() {
    let events = Events::default();
    let _installed = tracing::subscriber::set_default(events.clone());
    for revoked in [false, true] {
        let Linked {
            mut n, bob, first, ..
        } = the_new_device_wrote_first().await;
        let mailbox = n.profile.load(&public()).unwrap().unwrap().mailbox_id();
        let (_received, held) = opens_holding(&bob, &first);
        if revoked {
            let mut devices = alices_devices(&n);
            devices.revoke(&key_of(&n)).unwrap();
            let revoking = list_of(&n, 3, &devices);
            serve_list(&mut n, revoking).await;
        }
        confirms(&bob, &mut n.served, held.unwrap()).await;
        assert_eq!(held_grant(&bob, &n.remote(), b"public").is_some(), !revoked);
        let mut hex = String::new();
        for byte in mailbox.as_bytes() {
            write!(hex, "{byte:02x}").unwrap();
        }
        for (target, text) in events.0.lock().unwrap().iter() {
            assert!(
                !target.contains("grant_confirm")
                    && !target.contains("grants::gate")
                    && !target.contains("grants::receive"),
                "{target}: {text}"
            );
            assert!(!text.contains(&hex), "{target} names the mailbox");
        }
    }
}
