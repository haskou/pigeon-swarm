// SPDX-License-Identifier: AGPL-3.0-only
//! The sessions table of a real profile (ADR 0011 section 2.6, rules R1
//! to R4): two real profiles (`SQLCipher` files, Argon2id at its production
//! cost), real libsignal sessions, real signed records, real CB1 bindings. The
//! only double is the directory connection, which serves the records and the
//! bundle a node would and counts what is asked of it. A "restart" opens the
//! profile file again, so nothing but the database survives it.
//!
//! The replay of a first message after a restart is not tested here.

use crate::identifiers::DeviceId as SdkDeviceId;
use crate::identifiers::NetworkId as SdkNetworkId;
use crate::profile::environment::ProfileEnvironment;
use crate::size_class::SizeClass as SdkSizeClass;
use pigeon_core::outbox::inbox_read::OwnMailboxes;
use pigeon_core::registration::FirstRecords;
use pigeon_crypto::prekeys::RETIRED_STATIC_PREKEY_GRACE;
use pigeon_crypto::session::{Session, peer::SessionPeer, record::SessionRecordAddress};
use pigeon_proto::directory::{DirectoryRequest, RecordKind};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::private_prekeys::HeldPrekeys;
use pigeon_store::sessions::{SessionTable, plant_row_for_a_test, row_name};

use super::*;
use crate::linking::InboxOutcome;
use crate::test_network::network;
use crate::{
    directory::DirectoryClient,
    error::{PeerBundleCause, SdkError},
    profile::Received,
    scripted::MemoryDirectory,
    test_support::signing,
};
use pigeon_crypto::error::DirectoryError;

mod accept_gate;
mod accepted_not_sent;
mod base_key_lists;
mod confirmation;
mod contact_deletion;
mod contact_local_name;
mod contact_readd;
mod deleted_while_asking;
mod delivery_ack;
mod first_send_after_open;
mod grants;
mod heard_from;
mod history;
mod identity_change;
mod lazy_sweep;
mod left;
mod message_requests;
mod outbox;
mod outbox_paths;
mod outbox_resend;
mod own_account;
mod own_acknowledgement;
mod own_adoption;
mod own_adoption_receive;
mod own_adoption_rules;
mod own_grant_keep;
mod own_races;
mod own_rows;
mod own_send;
mod own_support;
mod owner_stack;
mod pending;
mod pending_accepted;
mod pending_no_receiver;
mod pending_order;
mod pending_scene;
mod refused_grant;
mod refused_ticket;
mod request_ack;
mod request_delete;
mod request_texts;
mod request_without_text;
mod reseal;
mod retention;
mod revoked_receive;
mod revoked_rows;
mod revoked_sends;
mod revoked_support;
mod revoked_sweep;
mod revoked_sweep_rows;
mod rolled_back_profile;
mod row_ids;
mod seen_messages;
mod send_conflict;
mod send_report;
mod sender;
mod sender_time;
mod stored_ack;
mod synthesized_target;
mod unsent_sends;
mod waiting_copy;
mod watermark;

/// The provenance byte of a session started here from a bundle, or confirmed.
const SEND_READY: u8 = 0x02;
/// The provenance byte of a session `bind` made and nothing confirmed.
const BOUND_NOT_CONFIRMED: u8 = 0x01;

/// Every row of the database of `party`, name and value: compared whole to prove that a refusal
/// stored nothing.
fn every_row_of(party: &Party) -> Vec<(String, Vec<u8>)> {
    // The own mailbox that a reader has: made before the rows are read, not by the read after it.
    party.profile.use_for_tests(b"public");
    party.profile.rows_for_a_test()
}

/// A real profile with its published records, and the directory that serves
/// what a node would about it.
struct Party {
    directory: tempfile::TempDir,
    seed: Vec<u8>,
    profile: Profile,
    account: Account,
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
    served: DirectoryClient<MemoryDirectory>,
}

async fn party(word: &str, one_time_prekeys: usize) -> Party {
    party_as_device(word, one_time_prekeys, 1).await
}

/// As [`party`], for device `device_id` of the account the word names: two
/// parties of one word are two devices of one account (the own account tests).
async fn party_as_device(word: &str, one_time_prekeys: usize, device_id: u8) -> Party {
    party_in(
        word,
        one_time_prekeys,
        device_id,
        &ProfileEnvironment::for_open(),
    )
    .await
}

/// As [`party_as_device`], with the profile opened in `environment` (a test that moves the wall
/// clock of the profile).
async fn party_in(
    word: &str,
    one_time_prekeys: usize,
    device_id: u8,
    environment: &ProfileEnvironment,
) -> Party {
    let seed = seed_of(word);
    let directory = tempfile::tempdir().unwrap();
    let profile = {
        Profile::open_or_create_as_device_in(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            &seed,
            SdkDeviceId::from_crypto(DeviceId::new(device_id).unwrap()),
            environment,
        )
        .unwrap()
    };
    let account = profile.account(&seed).unwrap();
    let key = profile.device_key_for_test();
    let mut served = DirectoryClient::new(MemoryDirectory::default());
    let mut records: FirstRecords = crate::test_support::signing::first_records(
        &account,
        key,
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    let batch = first_batch(
        &account.batch_signer(key).unwrap(),
        &mut records.private_prekeys,
        &served.node_peer_id(),
        FIRST_VERSION,
        PublicationRoom::check(0, one_time_prekeys).unwrap(),
    )
    .unwrap();
    profile
        .keep_private_prekeys(&records.private_prekeys)
        .unwrap();
    profile
        .keep_published_records(
            &account.account_id().unwrap(),
            &records.identity_doc,
            &records.device_list,
        )
        .unwrap();
    let (identity_doc, device_list) = (records.identity_doc.clone(), records.device_list.clone());
    served
        .publish_record_proto(
            RecordKind::IdentityDoc,
            records.identity_doc,
            crate::port::SendPermit::for_test(),
        )
        .await
        .unwrap();
    served
        .publish_record_proto(
            RecordKind::DeviceList,
            records.device_list,
            crate::port::SendPermit::for_test(),
        )
        .await
        .unwrap();
    served
        .publish_bundle(records.device_bundle, crate::port::SendPermit::for_test())
        .await
        .unwrap();
    served
        .publish_prekeys(batch, crate::port::SendPermit::for_test())
        .await
        .unwrap();
    Party {
        directory,
        seed,
        profile,
        account,
        identity_doc,
        device_list,
        served,
    }
}

impl Party {
    fn account_id(&self) -> AccountId {
        self.account.account_id().unwrap()
    }

    /// This party's device as a contact sees it: the active holder of its id in
    /// the list the profile published.
    fn remote(&self) -> RemoteDevice {
        self.profile
            .published_records_crypto(&self.account_id())
            .unwrap()
            .unwrap()
            .device_list_crypto()
            .active_device(self.account.device_id())
            .unwrap()
    }

    /// Stores the records that `peer` published when this party holds none of its account. A send
    /// of the product stores the contact before it seals, and a seal without one is refused. The own
    /// account is never a contact, and a contact that cannot be read is left as it is.
    fn holds_the_contact(&self, peer: &Self) {
        let account_id = peer.account_id();
        if account_id != self.account_id() {
            self.profile.hold_contact_for_a_test(
                &account_id,
                &peer.identity_doc,
                &peer.device_list,
            );
        }
    }

    /// Opens the profile file again, the way the next run does: nothing but the
    /// database file survives.
    fn restart(&mut self) {
        let path = self.directory.path().join("profile.db");
        self.profile = Profile::sharing_the_file(|| {
            Profile::open_or_create(&path, PASSWORD.as_bytes(), &self.seed)
        })
        .unwrap();
    }

    /// The row this party's table holds for `other`'s device, as stored.
    fn row_for(&self, other: &Self) -> Option<Vec<u8>> {
        self.profile
            .database
            .get(&row_name(
                &SessionRecordAddress::of(&other.remote()).unwrap(),
            ))
            .unwrap()
            .map(|bytes| bytes.to_vec())
    }

    /// Replaces the row for `other` by `value`, with no check, the way a damaged
    /// or edited database would hold it.
    fn plant_row_for(&self, other: &Self, value: &[u8]) {
        let name = row_name(&SessionRecordAddress::of(&other.remote()).unwrap());
        self.plant_row_at(&name, value);
    }

    /// Stores `value` as the session row named `name`, with no check: the one
    /// place the tests of the sessions write a row, whatever its name.
    fn plant_row_at(&self, name: &str, value: &[u8]) {
        plant_row_in(&self.profile, name, value);
    }

    fn session_row_count(&self) -> usize {
        self.profile
            .database
            .names_with_prefix("session.v1.")
            .unwrap()
            .len()
    }
}

/// The time of the test clock plus `days`.
struct LaterClock {
    days: u64,
}

impl Clock for LaterClock {
    fn now(&self) -> SystemTime {
        TestClock.now() + Duration::from_hours(24 * self.days)
    }
}

/// `from` seals `plaintext` for the device of `to`, which `to.served` serves.
async fn send(from: &Party, to: &mut Party, plaintext: &[u8]) -> Result<Vec<u8>, SdkError> {
    send_at(from, to, plaintext, clock()).await
}

async fn send_at(
    from: &Party,
    to: &mut Party,
    plaintext: &[u8],
    at: Arc<dyn Clock>,
) -> Result<Vec<u8>, SdkError> {
    from.holds_the_contact(to);
    let (peer, device_id) = (to.account_id(), to.account.device_id());
    let handle = from.profile.device_account().unwrap();
    from.profile
        .seal_for_device(
            &handle,
            &mut to.served,
            &peer,
            SdkDeviceId::from_crypto(device_id),
            plaintext,
            crate::test_network::SENT_MS,
            &from.profile.use_for_tests(b"public"),
            SdkSizeClass::MailboxPut,
            at,
            None,
        )
        .await
}

/// The network every party of these tests is in.
fn public() -> NetworkId {
    network(b"public")
}

/// `party` opens `blob` of the network `public` with a fresh inbox: nothing is held in memory.
fn open(party: &Party, blob: &[u8]) -> Result<Read, ReceiveError> {
    party
        .profile
        .inbox(clock())
        .reading(&party.profile.use_for_tests(b"public"))
        .read(&party.account, blob)
}

fn bundle_fetches(directory: &DirectoryClient<MemoryDirectory>) -> usize {
    directory
        .node()
        .requests
        .iter()
        .filter(|request| matches!(request, DirectoryRequest::FetchBundle { .. }))
        .count()
}

fn requests_made(directory: &DirectoryClient<MemoryDirectory>) -> usize {
    directory.node().requests.len()
}

fn starts_session(blob: &[u8]) -> bool {
    Inbox::starts_session(blob).unwrap()
}

/// Alice sent a first message to Bob and Bob opened it: Bob holds a `0x01`
/// record of Alice's device, and Alice a `0x02` one of his.
async fn bob_bound_alices_first_message() -> (Party, Party) {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let first = send(&alice, &mut bob, b"hello bob").await.unwrap();
    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"hello bob");
    assert_eq!(bob.row_for(&alice).unwrap()[0], BOUND_NOT_CONFIRMED);
    (alice, bob)
}

// R1, R2: what a send stores, and reuse.

#[tokio::test]
async fn a_first_send_stores_one_send_ready_record_for_the_device() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    assert_eq!(alice.session_row_count(), 0, "a new profile holds no rows");

    send(&alice, &mut bob, b"hello").await.unwrap();

    assert_eq!(alice.session_row_count(), 1);
    assert_eq!(alice.row_for(&bob).unwrap()[0], SEND_READY);
    assert_eq!(bundle_fetches(&bob.served), 1);
}

#[tokio::test]
async fn a_second_send_reuses_the_session_and_fetches_no_bundle() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let first = send(&alice, &mut bob, b"one").await.unwrap();
    let requests_after_first = requests_made(&bob.served);

    let second = send(&alice, &mut bob, b"two").await.unwrap();

    assert_eq!(bundle_fetches(&bob.served), 1, "one bundle, one prekey");
    assert_eq!(
        requests_made(&bob.served),
        requests_after_first,
        "the second send asked the directory for nothing"
    );
    assert_eq!(alice.session_row_count(), 1);
    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"one");
    assert_eq!(open(&bob, &second).unwrap().as_slice(), b"two");
}

#[tokio::test]
async fn a_send_after_a_restart_reuses_the_stored_session() {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"before").await.unwrap();
    alice.restart();

    let after = send(&alice, &mut bob, b"after").await.unwrap();

    assert_eq!(bundle_fetches(&bob.served), 1);
    assert_eq!(open(&bob, &after).unwrap().as_slice(), b"after");
}

// R2, R4: the byte survives a restart and decides.

#[tokio::test]
async fn bound_sessions_survive_a_restart_and_stay_two_way() {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    // Bob starts a session with Alice from her bundle first (the message is lost
    // in transit), so his record of her device is `0x02` when her first message
    // binds into it: the byte stays `0x02` (R2, "simultaneous initiation").
    send(&bob, &mut alice, b"lost in transit").await.unwrap();
    let first = send(&alice, &mut bob, b"hello bob").await.unwrap();
    bob.restart();
    alice.restart();

    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"hello bob");
    bob.restart();
    assert_eq!(bob.row_for(&alice).unwrap()[0], SEND_READY);

    let fetches_before_reply = bundle_fetches(&alice.served);
    let reply = send(&bob, &mut alice, b"hello alice").await.unwrap();
    assert_eq!(bundle_fetches(&alice.served), fetches_before_reply);
    assert!(!starts_session(&reply), "the reply is a ratchet message");
    alice.restart();
    assert_eq!(open(&alice, &reply).unwrap().as_slice(), b"hello alice");

    alice.restart();
    let second = send(&alice, &mut bob, b"second").await.unwrap();
    assert!(!starts_session(&second), "Alice's session is two-way now");
    assert_eq!(bundle_fetches(&bob.served), 1, "no bundle after the reply");
    bob.restart();
    assert_eq!(open(&bob, &second).unwrap().as_slice(), b"second");
}

/// The held set is read again for a blob that starts a session and never for
/// an established one: the cached inbox serves it, so it opens although the
/// record of the held set is gone from the store.
#[tokio::test]
async fn an_established_message_opens_on_the_cached_inbox_without_reading_the_held_set() {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let carol = party("carol", 1).await;
    let first = send(&alice, &mut bob, b"hello bob").await.unwrap();
    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"hello bob");
    let reply = send(&bob, &mut alice, b"hello alice").await.unwrap();
    assert_eq!(open(&alice, &reply).unwrap().as_slice(), b"hello alice");
    let established = send(&alice, &mut bob, b"second").await.unwrap();
    assert!(!starts_session(&established), "a ratchet message");
    let warming = send(&carol, &mut bob, b"builds the inbox").await.unwrap();
    assert!(starts_session(&warming));
    let mut inbox = bob.profile.inbox(clock());
    assert_eq!(
        inbox.read(&bob.account, &warming).unwrap().as_slice(),
        b"builds the inbox"
    );
    bob.profile.database.delete("prekeys.private.v1").unwrap();

    let opened = inbox.read(&bob.account, &established);

    assert_eq!(opened.unwrap().as_slice(), b"second");
}

// R2: a row the import refuses counts as no record.

/// Alice sends once, `damage` turns her stored row into something the import
/// must refuse, and the next send starts from a bundle: the row is never used
/// to send and a new `0x02` record replaces it.
async fn a_refused_row_is_replaced_by_a_send_from_a_bundle(
    case: &str,
    damage: impl FnOnce(Vec<u8>) -> Vec<u8>,
) {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"first").await.unwrap();
    let damaged = damage(alice.row_for(&bob).unwrap());
    alice.plant_row_for(&bob, &damaged);

    let next = send(&alice, &mut bob, b"next").await.unwrap();

    assert_eq!(
        bundle_fetches(&bob.served),
        2,
        "{case}: the damaged row did not send"
    );
    let replacement = alice.row_for(&bob).unwrap();
    assert_ne!(replacement, damaged, "{case}");
    assert_eq!(replacement[0], SEND_READY, "{case}");
    assert_eq!(open(&bob, &next).unwrap().as_slice(), b"next", "{case}");
}

/// Each damage to a send-ready row makes the reader refuse it, and the next
/// send replaces it from a bundle.
#[tokio::test]
async fn a_damaged_row_is_replaced_by_a_send_from_a_bundle() {
    type Damage = fn(Vec<u8>) -> Vec<u8>;
    let cases: [(&str, Damage); 4] = [
        (
            "a_row_with_the_byte_zero_is_replaced_by_a_send_from_a_bundle",
            |mut row| {
                row[0] = 0x00;
                row
            },
        ),
        (
            "a_row_with_an_unknown_byte_is_replaced_by_a_send_from_a_bundle",
            |mut row| {
                row[0] = 0x03;
                row
            },
        ),
        ("an_empty_row_is_replaced_by_a_send_from_a_bundle", |_| {
            Vec::new()
        }),
        (
            "a_row_cut_short_is_replaced_by_a_send_from_a_bundle",
            |row| row[..40].to_vec(),
        ),
    ];
    for (case, damage) in cases {
        a_refused_row_is_replaced_by_a_send_from_a_bundle(case, damage).await;
    }
}

#[tokio::test]
async fn a_row_copied_under_the_address_of_another_device_is_refused() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let mut carol = party("carol", 3).await;
    alice
        .profile
        .accept_contact_crypto(&carol.account_id(), &carol.identity_doc, &carol.device_list)
        .unwrap();
    send(&alice, &mut bob, b"to bob").await.unwrap();
    let bobs_row = alice.row_for(&bob).unwrap();
    // Bob's valid, send-ready record is planted where Carol's would be.
    alice.plant_row_for(&carol, &bobs_row);

    let to_carol = send(&alice, &mut carol, b"to carol").await.unwrap();

    assert_eq!(
        bundle_fetches(&carol.served),
        1,
        "Bob's record did not send"
    );
    assert_eq!(open(&carol, &to_carol).unwrap().as_slice(), b"to carol");
    assert!(
        alice.row_for(&bob).unwrap() == bobs_row,
        "Bob's row is intact"
    );
}

// R4: the active holder, and the stale start.

#[tokio::test]
async fn a_device_the_held_list_revokes_gets_no_send_on_its_send_ready_record() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"before the revocation")
        .await
        .unwrap();
    let row_before = alice.row_for(&bob).unwrap();
    let (identity, identity_pq) = (
        bob.account.identity().unwrap(),
        bob.account.identity_pq().unwrap(),
    );
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let mut devices = DeviceSet::new();
    let key = bob.profile.signer().public_key().unwrap();
    devices.add(bob.account.device_id(), key).unwrap();
    devices.revoke(&key).unwrap();
    let revoking = signing::device_list(&signer, FIRST_VERSION + 1, &devices).unwrap();
    alice
        .profile
        .accept_contact_crypto(&bob.account_id(), &bob.identity_doc, &revoking)
        .unwrap();
    assert!(alice.row_for(&bob).is_none(), "the revocation took the row");
    // The row back under the revoked key, as a restored file would hold it: the
    // refusal below is the holder check of the send, not the missing row.
    alice.plant_row_for(&bob, &row_before);
    let requests_before = requests_made(&bob.served);

    let refused = send(&alice, &mut bob, b"after the revocation").await;

    assert!(
        matches!(refused, Err(SdkError::PeerBundle(_))),
        "{refused:?}"
    );
    assert!(
        alice.row_for(&bob).unwrap() == row_before,
        "the refused send left the row as it was"
    );
    assert_eq!(requests_made(&bob.served), requests_before);
}

#[tokio::test]
async fn a_start_that_went_stale_starts_a_new_state_from_a_bundle() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"started").await.unwrap();
    let thirty_one_days_later: Arc<dyn Clock> = Arc::new(LaterClock { days: 31 });

    let next = send_at(&alice, &mut bob, b"much later", thirty_one_days_later)
        .await
        .unwrap();

    assert_eq!(
        bundle_fetches(&bob.served),
        2,
        "a stale start needs a bundle"
    );
    assert_eq!(alice.row_for(&bob).unwrap()[0], SEND_READY);
    assert_eq!(
        alice.session_row_count(),
        1,
        "one record per device address"
    );
    assert_eq!(open(&bob, &next).unwrap().as_slice(), b"much later");
}

// Step 6: the session is stored with the contact and the prekey, or not at all.

#[test]
fn a_first_message_stores_its_session_with_the_contact_and_the_spent_prekey() {
    let bob = receiver(3);
    let alice = sender("alice");
    let first = bob.first_message_from(&alice, 0, b"hello");

    bob.profile
        .inbox(clock())
        .read(&bob.device.account, &first)
        .unwrap();

    let restarted = bob.restarted();
    assert_eq!(
        restarted
            .database
            .names_with_prefix("session.v1.")
            .unwrap()
            .len(),
        1
    );
    assert!(
        restarted
            .contact_crypto(&alice.account_id())
            .unwrap()
            .is_some()
    );
    assert_eq!(restarted.held_one_time_prekey_ids().unwrap().len(), 2);
}

#[test]
fn a_first_message_that_loses_the_prekey_swap_stores_no_session_and_no_contact() {
    let bob = receiver(8);
    let alice = sender("alice");
    let first = bob.first_message_from(&alice, 0, b"first");
    let other = bob.restarted();
    let mut inbox = bob.profile.inbox(clock());
    // Another handle changes the prekey record before every swap, so every
    // round of the transaction loses it.
    let _hook = set_before_swap(move || other_handle_removes_the_last_id(&other));

    let refused = inbox.read(&bob.device.account, &first);

    assert!(
        matches!(refused, Err(ReceiveError::Contended)),
        "{refused:?}"
    );
    let restarted = bob.restarted();
    assert_eq!(
        restarted
            .database
            .names_with_prefix("session.v1.")
            .unwrap()
            .len(),
        0,
        "the session of a rolled-back transaction is not stored"
    );
    assert!(
        restarted
            .contact_crypto(&alice.account_id())
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_session_written_by_another_handle_after_the_open_is_not_overwritten() {
    let bob = receiver(3);
    let alice = sender("alice");
    // Three messages of one session, none answered, and no one-time prekey, so
    // each is a session-starting message on the same state.
    let mut conversation = bob.conversation(&alice, usize::MAX);
    let first = alice.seal(&mut conversation, b"first");
    let second = alice.seal(&mut conversation, b"second");
    let third = alice.seal(&mut conversation, b"third");
    bob.profile
        .inbox(clock())
        .read(&bob.device.account, &first)
        .unwrap();
    let other = bob.restarted();
    let (account, third_for_other) = (other.account(&bob.seed).unwrap(), third.clone());
    let mut fired = false;
    let _hook = set_before_contact_store(move || {
        if !fired {
            fired = true;
            // The other handle opens the third message between the read of the
            // record and the commit of the second one.
            other
                .inbox(clock())
                .read(&account, &third_for_other)
                .unwrap();
        }
    });

    let opened = bob
        .profile
        .inbox(clock())
        .read(&bob.device.account, &second)
        .unwrap();

    assert_eq!(opened.as_slice(), b"second");
    let mut later = bob.profile.inbox(clock());
    // Both are consumed in the stored record: neither opens again. A commit that
    // had overwritten the other handle's step would let the third open twice.
    assert!(later.read(&bob.device.account, &third).is_err());
    assert!(later.read(&bob.device.account, &second).is_err());
}

/// `party` opens `blob` through the public reader of its mailbox, the linking
/// handler first.
async fn open_or_link(party: &Party, blob: &[u8]) -> InboxOutcome {
    let handle = party.profile.device_account().unwrap();
    party
        .profile
        .inbox(clock())
        .open_or_link(&handle, blob)
        .await
        .unwrap()
}

fn is_device_not_active<T>(result: &Result<T, SdkError>) -> bool {
    matches!(
        result,
        Err(SdkError::PeerBundle(PeerBundleCause(
            DirectoryError::DeviceNotActive
        )))
    )
}

/// A clock `RETIRED_STATIC_PREKEY_GRACE` after [`TestClock`].
struct AfterTheGrace;

impl Clock for AfterTheGrace {
    fn now(&self) -> SystemTime {
        TestClock.now() + RETIRED_STATIC_PREKEY_GRACE
    }
}

/// Wipes the prekey pair `receiver` holds with the wipe of the product, and returns how many
/// seen-base-key rows it removed: the pair is rotated out and stamped, and
/// `Vault::drop_retired_prekeys` runs after the grace and deletes the rows of the pair, as an
/// app open does; the first-message tests cannot wait for a rotation, and the generic deleters
/// refuse these names. The set the receiver held is then put back, so its first messages still
/// open on that pair: what the wipe takes is the rows.
pub(super) fn wipe_the_held_pair(receiver: &Receiver) -> usize {
    let profile = &receiver.profile;
    let (registration_id, device_id) = (
        profile.signer().registration_id(),
        profile.crypto_device_id(),
    );
    let database = &profile.database;
    let held = || {
        profile
            .vault
            .sealed_prekeys(database, registration_id, device_id)
            .unwrap()
            .expect("the receiver holds its prekeys")
    };
    let before = held();
    let HeldPrekeys {
        sealed,
        mut prekeys,
    } = held();
    let identity = profile.stored_account().unwrap().identity().unwrap();
    prekeys
        .rotate_static_prekeys(&identity, &TestClock)
        .unwrap();
    assert_eq!(prekeys.stamp_retired(&TestClock), Ok(true));
    database
        .transaction(|transaction| {
            profile.vault.replace_prekeys_in(
                transaction,
                registration_id,
                device_id,
                &sealed,
                &prekeys,
            )
        })
        .unwrap();
    let rows = database
        .names_with_prefix("seen-base-key.v1.")
        .unwrap()
        .len();
    let wiped = profile
        .vault
        .drop_retired_prekeys(database, registration_id, device_id, &AfterTheGrace)
        .unwrap();
    assert!(wiped.is_some(), "the retired pair is wiped");
    let after = database
        .names_with_prefix("seen-base-key.v1.")
        .unwrap()
        .len();
    database
        .transaction(|transaction| {
            profile.vault.replace_prekeys_in(
                transaction,
                registration_id,
                device_id,
                &held().sealed,
                &before.prekeys,
            )
        })
        .unwrap();
    rows - after
}

/// Stores `value` as the row named `name` of the database of `profile`, with no check: the one
/// place the tests of the sessions write a row, whatever its name.
pub(super) fn plant_row_in(profile: &Profile, name: &str, value: &[u8]) {
    plant_row_for_a_test(&profile.database, name, value).unwrap();
}

/// The conversation of `from` on the session it holds with the device of the contact `to`.
fn conversation_with(from: &Party, to: &Party) -> OutboundConversation {
    let session = Session::import_stored(
        &SessionTable::new(&from.profile.database),
        &from.account.identity().unwrap(),
        from.account.keys().unwrap(),
        from.account.device_id(),
        from.account.registration_id(),
        &SessionPeer::new(to.account.keys().unwrap(), &to.remote()).unwrap(),
        clock(),
    )
    .unwrap()
    .expect("a session row");
    OutboundConversation::resume(&from.account, session).unwrap()
}
