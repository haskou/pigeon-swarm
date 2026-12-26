// SPDX-License-Identifier: AGPL-3.0-only
//! The seen message ids on real profiles (ADR 0021 section 2.6.2, "Seen message ids (receiver)"):
//! a text that arrives in two ciphertexts is shown once, whichever path opens it; the lookup is
//! part of the ratchet commit, so an id that does not read back rolls the step back; the id is
//! added with the history row, or alone; the form of the entry decides what a duplicate is owed.
//! Real `SQLCipher` files, real libsignal sessions, real signed records; the only double is the
//! directory connection.

use pigeon_core::{outbox::MessageId, payload::BlobSource};
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::{
    error::{SeenMessageError, StoreError},
    seen_messages::{Seen, lookup_in, sweep},
};

use super::*;
use super::{grants::with_mailbox, send_conflict::OtherHandle};
use crate::{
    error::StoreCause,
    profile::{
        AckDue,
        devices::grants::{
            gate::GrantSource,
            send::{PeerDevice, SendContent},
        },
        history::fault_hook,
    },
};

/// The id every test names; `other` is another.
pub(super) fn id(number: u8) -> MessageId {
    MessageId::from_bytes([number; 16])
}

/// `from` seals `text` as the copy `id` for the device of `to`: two seals of one id are two
/// ciphertexts of one message.
pub(super) async fn send_id(from: &Party, to: &mut Party, text: &[u8], id: MessageId) -> Vec<u8> {
    send_id_at(from, to, text, id, crate::test_network::SENT_MS).await
}

/// As [`send_id`], for a copy that carries the sender time `sent_ms`.
pub(super) async fn send_id_at(
    from: &Party,
    to: &mut Party,
    text: &[u8],
    id: MessageId,
    sent_ms: u64,
) -> Vec<u8> {
    from.holds_the_contact(to);
    let (peer, device_id) = (to.account_id(), to.account.device_id());
    let handle = from.profile.device_account().unwrap();
    from.profile
        .seal_content_for_device(
            &handle,
            &mut to.served,
            PeerDevice {
                peer: &peer,
                device_id,
            },
            &SendContent::text(
                text,
                id,
                sent_ms,
                &from.profile.use_for_tests(b"public"),
                SizeClass::MailboxPut,
            ),
            clock(),
            None,
        )
        .await
        .unwrap()
}

/// What `owner` holds for the id `id` of `from`.
pub(super) fn entry(owner: &Party, from: &Party, id: &MessageId) -> Option<Seen> {
    let account = from.account_id();
    owner
        .profile
        .database
        .transaction::<_, StoreError>(|transaction| lookup_in(transaction, &account, id))
        .unwrap()
}

/// `owner` opens `sealed` with the inbox `inbox`: the text and what the open handed, or the error.
pub(super) fn open_in(
    owner: &Party,
    inbox: &mut ProfileInbox<'_>,
    sealed: &[u8],
) -> Result<(Read, Replies), ReceiveError> {
    inbox.read_handing(&owner.account, sealed, BlobSource::Mailbox)
}

/// Bob wrote to Alice, so a list of hers was fetched in his open and her messages name their
/// sender; the message was lost, so her first message to him starts a session.
pub(super) async fn bob_wrote_first() -> (Party, Party) {
    let mut alice = party("alice", 3).await;
    let bob = party("bob", 3).await;
    send(&bob, &mut alice, b"lost in transit").await.unwrap();
    (alice, bob)
}

/// Bob opened Alice's first message and Alice opened his reply: her next messages are ratchet
/// messages, which Bob opens on his stored session.
pub(super) async fn established() -> (Party, Party) {
    let (mut alice, mut bob) = bob_wrote_first().await;
    let first = send_id(&alice, &mut bob, b"first", id(1)).await;
    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"first");
    let reply = send(&bob, &mut alice, b"reply").await.unwrap();
    open(&alice, &reply).unwrap();
    (alice, bob)
}

/// The texts of the conversation `owner` holds with `peer`.
pub(super) fn texts(owner: &Party, peer: &Party) -> Vec<Vec<u8>> {
    let page = owner
        .profile
        .history_page(&peer.account_id(), None, 100)
        .unwrap();
    page.messages()
        .iter()
        .map(|message| message.text().to_vec())
        .collect()
}

/// The texts of the message request of `peer` that `owner` holds, oldest first.
pub(super) fn request_texts(owner: &Party, peer: &Party) -> Vec<Vec<u8>> {
    let account = crate::identifiers::AccountId::from_crypto(peer.account_id());
    let kept = owner.profile.message_request_texts(&account).unwrap();
    kept.texts()
        .iter()
        .map(|kept| kept.text().to_vec())
        .collect()
}

pub(super) fn seen_names(owner: &Party) -> Vec<String> {
    owner
        .profile
        .database
        .names_with_prefix("seen-message.")
        .unwrap()
}

#[tokio::test]
async fn a_second_copy_of_a_session_starting_text_is_not_shown_and_its_session_step_is_stored() {
    let (alice, mut bob) = bob_wrote_first().await;
    let mut alice = alice;
    let one = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let again = send_id(&alice, &mut bob, b"hello", id(7)).await;
    assert!(starts_session(&one) && starts_session(&again));
    assert_eq!(open(&bob, &one).unwrap().as_slice(), b"hello");

    let refused = open(&bob, &again);

    assert!(
        matches!(refused, Err(ReceiveError::AlreadyShown)),
        "{refused:?}"
    );
    assert_eq!(request_texts(&bob, &alice), [b"hello".to_vec()]);
    // The step the second copy made is stored: a third message of the session opens.
    let third = send_id(&alice, &mut bob, b"third", id(8)).await;
    assert_eq!(open(&bob, &third).unwrap().as_slice(), b"third");
    assert_ne!(alice.account_id(), bob.account_id());
    alice.restart();
}

#[tokio::test]
async fn a_second_copy_on_an_established_session_is_not_shown_and_its_ratchet_step_is_stored() {
    let (mut alice, mut bob) = established().await;
    let one = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let again = send_id(&alice, &mut bob, b"hello", id(7)).await;
    assert!(!starts_session(&one) && !starts_session(&again));
    assert_eq!(open(&bob, &one).unwrap().as_slice(), b"hello");

    let refused = open(&bob, &again);

    assert!(
        matches!(refused, Err(ReceiveError::AlreadyShown)),
        "{refused:?}"
    );
    assert_eq!(
        request_texts(&bob, &alice),
        [b"first".to_vec(), b"hello".to_vec()]
    );
    let third = send_id(&alice, &mut bob, b"third", id(8)).await;
    assert_eq!(open(&bob, &third).unwrap().as_slice(), b"third");
    // A copy is opened once: the sealed that was refused as a duplicate is a replay now.
    assert!(open(&bob, &again).is_err());
    alice.restart();
}

#[tokio::test]
async fn a_hit_writes_no_history_row_no_grant_and_no_seen_record() {
    let (alice, mut bob) = established().await;
    with_mailbox(&alice, b"public");
    alice.profile.accept_request_for_a_test(&bob.account_id());
    let one = send_id(&alice, &mut bob, b"hello", id(7)).await;
    open(&bob, &one).unwrap();
    let names = seen_names(&bob);
    let history = bob.profile.database.names_with_prefix("history.").unwrap();
    let again = send_id(&alice, &mut bob, b"hello", id(7)).await;

    assert!(matches!(
        open(&bob, &again),
        Err(ReceiveError::AlreadyShown)
    ));

    assert_eq!(seen_names(&bob), names, "the set holds what it held");
    assert_eq!(
        bob.profile.database.names_with_prefix("history.").unwrap(),
        history
    );
}

#[tokio::test]
async fn the_same_id_from_two_senders_is_shown_for_each() {
    let (alice, mut bob) = established().await;
    let mut carol = party("carol", 3).await;
    send(&bob, &mut carol, b"to carol").await.unwrap();
    let from_alice = send_id(&alice, &mut bob, b"from alice", id(9)).await;
    let from_carol = send_id(&carol, &mut bob, b"from carol", id(9)).await;

    assert_eq!(open(&bob, &from_alice).unwrap().as_slice(), b"from alice");
    assert_eq!(open(&bob, &from_carol).unwrap().as_slice(), b"from carol");

    assert!(entry(&bob, &alice, &id(9)).is_some());
    assert!(entry(&bob, &carol, &id(9)).is_some());
}

#[tokio::test]
async fn a_stored_id_that_does_not_read_back_rolls_the_ratchet_step_back_and_a_retry_opens_the_blob()
 {
    let (alice, mut bob) = established().await;
    let name = pigeon_store::seen_messages::shown_row_name(&alice.account_id(), &id(7));
    bob.plant_row_at(&name, &[0x01, 0, 0]);
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;

    let refused = open(&bob, &sealed);

    assert!(
        matches!(
            refused,
            Err(ReceiveError::Store(StoreCause(StoreError::SeenMessage(
                SeenMessageError::SeenMessageMalformed
            ))))
        ),
        "{refused:?}"
    );
    // The step was not stored: once the damaged record is gone (a range read deletes it), the
    // same sealed opens.
    sweep(&bob.profile.database, 0).unwrap();
    assert_eq!(open(&bob, &sealed).unwrap().as_slice(), b"hello");
    assert!(matches!(entry(&bob, &alice, &id(7)), Some(Seen::Owed(_))));
}

#[tokio::test]
async fn a_stored_id_that_does_not_read_back_leaves_a_first_message_unstored_and_retryable() {
    let (alice, mut bob) = bob_wrote_first().await;
    let name = pigeon_store::seen_messages::owed_row_name(&alice.account_id(), &id(7));
    bob.plant_row_at(&name, &[0x01; 41]);
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let prekeys = bob.profile.held_one_time_prekey_ids().unwrap();
    let sessions = bob.session_row_count();

    let refused = open(&bob, &sealed);

    assert!(
        matches!(
            refused,
            Err(ReceiveError::Records(SdkError::Store(StoreCause(
                StoreError::SeenMessage(SeenMessageError::SeenMessageMalformed)
            ))))
        ),
        "{refused:?}"
    );
    assert_eq!(bob.profile.held_one_time_prekey_ids().unwrap(), prekeys);
    assert_eq!(bob.session_row_count(), sessions, "no session was stored");
    sweep(&bob.profile.database, 0).unwrap();
    assert_eq!(open(&bob, &sealed).unwrap().as_slice(), b"hello");
}

#[tokio::test]
async fn an_entry_in_both_forms_is_malformed_and_the_blob_stays_retryable() {
    let (alice, mut bob) = established().await;
    let (shown, owed) = (
        pigeon_store::seen_messages::shown_row_name(&alice.account_id(), &id(7)),
        pigeon_store::seen_messages::owed_row_name(&alice.account_id(), &id(7)),
    );
    bob.plant_row_at(&shown, &[0x01, 0, 0, 0, 0, 0, 0, 0, 5]);
    bob.plant_row_at(&owed, &[0x01; 42]);
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;

    let refused = open(&bob, &sealed);

    assert!(
        matches!(refused, Err(ReceiveError::Store(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn the_first_seen_time_is_the_wall_clock_of_the_profile() {
    let clock = pigeon_platform::clock::ManualClock::at(
        std::time::UNIX_EPOCH + Duration::from_hours(500_000),
    );
    let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
    let mut alice = party("alice", 3).await;
    let bob = party_in("bob", 3, 1, &environment).await;
    send(&bob, &mut alice, b"lost").await.unwrap();
    let mut bob = bob;
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    open(&bob, &sealed).unwrap();

    let seen = entry(&bob, &alice, &id(7)).expect("an entry");
    assert!(matches!(seen, Seen::Owed(_)), "{seen:?}");
    assert_eq!(seen.first_seen(), 500_000 * 3600);
    assert_eq!(seen.sender_time_ms(), crate::test_network::SENT_MS);
}

#[tokio::test]
async fn two_copies_of_one_id_that_race_past_the_lookup_are_shown_once() {
    let (mut alice, mut bob) = established().await;
    bob.profile.accept_request_for_a_test(&alice.account_id());
    let (one, two) = (
        send_id(&alice, &mut bob, b"hello", id(7)).await,
        send_id(&alice, &mut bob, b"hello", id(7)).await,
    );
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    // Another handle on the file, as a second receiver of the profile would be.
    let path = bob.directory.path().join("profile.db");
    let other = Profile::sharing_the_file(|| {
        Profile::open_or_create(&path, PASSWORD.as_bytes(), &bob.seed)
    })
    .unwrap();
    let account = other.account(&bob.seed).unwrap();
    let alice_id = alice.account_id();
    alice
        .served
        .learn_contact_list(&other, &alice_id)
        .await
        .unwrap();
    let second = std::rc::Rc::new(std::cell::RefCell::new(None));
    let _gap = {
        let second = std::rc::Rc::clone(&second);
        fault_hook::before_write(move || {
            // The other copy opens in the gap between the lookup of the first and its insert.
            *second.borrow_mut() = Some(
                other
                    .inbox(clock())
                    .reading(&other.use_for_tests(b"public"))
                    .read_handing(&account, &two, BlobSource::Mailbox)
                    .map(|(received, ..)| received.as_slice().to_vec()),
            );
        })
    };

    let first = open_in(&bob, &mut inbox, &one);

    assert!(
        matches!(first, Err(ReceiveError::AlreadyShown)),
        "{:?}",
        first.map(|_| ())
    );
    let second = second.borrow_mut().take().expect("the gap was reached");
    assert_eq!(
        second.unwrap(),
        b"hello".to_vec(),
        "the copy that inserted first is shown"
    );
    assert_eq!(
        texts(&bob, &alice),
        [b"hello".to_vec(), b"first".to_vec()],
        "the copy that lost the insert wrote no second row"
    );
    assert!(matches!(entry(&bob, &alice, &id(7)), Some(Seen::Owed(_))));
}

// Acknowledgements: what the form of an entry owes the sender device.

/// `owner` holds a grant of `sender`'s mailbox in `public`.
pub(super) fn holds_grant_of(owner: &Party, sender: &Party) {
    holds_grant_in(owner, sender, b"public");
}

/// `owner` holds a grant of `sender`'s mailbox in the network called `name`.
fn holds_grant_in(owner: &Party, sender: &Party, name: &[u8]) {
    let device = sender.remote();
    let networks = [network(name)];
    owner.profile.keep_received_grant(
        &GrantSource {
            held_holder: Some(&device),
            sender: &device,
            sender_networks: &networks,
        },
        &super::grants::received_grant(name),
    );
}

/// `owner` seals and queues the acknowledgement `due` through the directory of `peer`.
pub(super) async fn queue_ack(
    owner: &Party,
    peer: &mut Party,
    due: AckDue,
) -> Option<SessionRecordAddress> {
    let handle = owner.profile.device_account().unwrap();
    // As the receiver does before its first wait.
    owner
        .profile
        .keep_ack_owed(&due, &owner.profile.use_for_tests(b"public"));
    owner
        .profile
        .queue_ack(
            &mut peer.served,
            &handle,
            &clock(),
            &due,
            &owner.profile.use_for_tests(b"public"),
        )
        .await
}

/// How many acknowledgement copies `owner` holds queued for the device of `peer`.
pub(super) fn queued_for(owner: &Party, peer: &Party) -> usize {
    let address = SessionRecordAddress::of(&peer.remote()).unwrap();
    usize::from(
        owner
            .profile
            .queue_head(&address, &OwnMailboxes::unread(b"public"))
            .unwrap()
            .is_some(),
    )
}

/// Bob made Alice an accepted correspondent and holds her grant: her first text is acknowledged.
pub(super) async fn bob_accepted_alice() -> (Party, Party) {
    let (alice, bob) = established().await;
    with_mailbox(&bob, b"public");
    bob.profile.accept_request_for_a_test(&alice.account_id());
    holds_grant_of(&bob, &alice);
    (alice, bob)
}

/// The first-seen time of an entry, whatever its form.
pub(super) fn first_seen(seen: Option<Seen>) -> u64 {
    seen.expect("an entry").first_seen()
}

#[tokio::test]
async fn an_accepted_correspondents_text_is_written_owed_and_the_queued_acknowledgement_settles_it()
{
    let (mut alice, mut bob) = bob_accepted_alice().await;
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));

    let (received, replies) = open_in(&bob, &mut inbox, &sealed).unwrap();

    assert_eq!(received.as_slice(), b"hello");
    let due = replies
        .ack
        .expect("an accepted correspondent's text is acknowledged");
    let owed = entry(&bob, &alice, &id(7));
    assert!(matches!(owed, Some(Seen::Owed(_))), "{owed:?}");
    let seen_at = first_seen(owed);

    assert!(queue_ack(&bob, &mut alice, due).await.is_some());

    assert_eq!(
        entry(&bob, &alice, &id(7)),
        Some(Seen::Shown {
            first_seen: seen_at,
            sender_time_ms: crate::test_network::SENT_MS
        })
    );
    assert_eq!(queued_for(&bob, &alice), 1);
}

#[tokio::test]
async fn a_text_read_by_an_inbox_that_names_no_network_is_shown_and_never_acknowledged() {
    let (alice, mut bob) = bob_accepted_alice().await;
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut inbox = bob.profile.inbox(clock());

    let (received, replies) = open_in(&bob, &mut inbox, &sealed).unwrap();

    assert_eq!(received.as_slice(), b"hello");
    assert!(replies.ack.is_none());
    let shown = entry(&bob, &alice, &id(7));
    assert!(matches!(shown, Some(Seen::Shown { .. })), "{shown:?}");
}

/// The end settled every owed entry of the network, and the text is opened already: it is kept, and
/// its entry is settled like the others.
#[tokio::test]
async fn a_text_opened_before_the_end_of_the_use_and_stored_after_it_owes_no_acknowledgement() {
    let (alice, mut bob) = bob_accepted_alice().await;
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let used = bob.profile.use_for_tests(b"public");
    let mut inbox = bob.profile.inbox(clock()).reading(&used);
    let (other, network) = (
        OtherHandle::of(&bob, &alice).profile,
        used.network().clone(),
    );
    let hook = fault_hook::before_write(move || {
        other.end_network(&network, false).unwrap();
    });

    let (received, _) = open_in(&bob, &mut inbox, &sealed).unwrap();
    drop(hook);

    assert_eq!(received.as_slice(), b"hello");
    assert!(bob.profile.check_use(&used).is_err(), "the use ended");
    let shown = entry(&bob, &alice, &id(7));
    assert!(matches!(shown, Some(Seen::Shown { .. })), "{shown:?}");
}

#[tokio::test]
async fn an_owed_entry_that_two_listings_name_gets_one_acknowledgement_not_two() {
    let (mut alice, mut bob) = bob_accepted_alice().await;
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    open_in(&bob, &mut inbox, &sealed).unwrap();
    // Two receivers of one profile list the same owed entry before either of them seals.
    let first = bob.profile.owed_acks(None).pop().expect("an owed entry");
    let second = bob
        .profile
        .owed_acks(None)
        .pop()
        .expect("the same owed entry");

    assert!(queue_ack(&bob, &mut alice, first).await.is_some());
    assert!(
        queue_ack(&bob, &mut alice, second).await.is_none(),
        "the entry was settled by the first seal"
    );

    let queued = bob
        .profile
        .database
        .transaction(|transaction| {
            bob.profile
                .drop_queued_for_account(transaction, &alice.account_id())
        })
        .unwrap();
    assert_eq!(queued, 1, "one acknowledgement is queued for the one id");
}

#[tokio::test]
async fn a_late_acknowledgement_of_one_network_leaves_the_entry_owed_in_another() {
    let (mut alice, mut bob) = bob_accepted_alice().await;
    let second = network(b"second");
    with_mailbox(&bob, b"second");
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    open_in(&bob, &mut inbox, &sealed).unwrap();
    let listed = || bob.profile.owed_acks(None).pop().expect("an owed entry");
    let (first, late) = (listed(), listed());
    assert!(queue_ack(&bob, &mut alice, first).await.is_some());
    // The receiver of the second network reads one more copy of the text.
    let again = AckDue::shown_again_for_a_test(alice.remote(), id(7));
    bob.profile
        .keep_ack_owed(&again, &bob.profile.use_for_tests(second.as_bytes()));
    let queued = || {
        let names = bob.profile.database.names_with_prefix("outbox.q.v1.");
        names.unwrap().len()
    };

    let sent = queue_ack(&bob, &mut alice, late).await;

    assert!(sent.is_none(), "the entry is owed in the other network");
    let Some(Seen::Owed(owed)) = entry(&bob, &alice, &id(7)) else {
        panic!("the entry stays owed");
    };
    assert_eq!(owed.network(), second.as_bytes());
    let listed_in = |network| {
        let due = bob.profile.owed_acks_of(&alice.account_id(), network);
        due.len()
    };
    // The first text of the session is owed in `public`: each network lists only its own entry.
    assert_eq!(listed_in(&second), 1);
    assert_eq!(listed_in(&public()), 1);
    assert_eq!(queued(), 1, "the acknowledgement of the first network");

    holds_grant_in(&bob, &alice, b"second");
    let handle = bob.profile.device_account().unwrap();
    let sent = bob
        .profile
        .queue_ack(
            &mut alice.served,
            &handle,
            &clock(),
            &again,
            &bob.profile.use_for_tests(second.as_bytes()),
        )
        .await;
    assert!(sent.is_some());
    assert!(matches!(
        entry(&bob, &alice, &id(7)),
        Some(Seen::Shown { .. })
    ));
    assert_eq!(queued(), 2);
}

#[tokio::test]
async fn an_acknowledgement_that_cannot_be_queued_leaves_the_entry_owed() {
    let (alice, mut bob) = established().await;
    // Accepted, no grant of her mailbox held: nothing can be queued.
    with_mailbox(&bob, b"public");
    bob.profile.accept_request_for_a_test(&alice.account_id());
    let mut alice = alice;
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    let (_, replies) = open_in(&bob, &mut inbox, &sealed).unwrap();

    let queued = queue_ack(&bob, &mut alice, replies.ack.unwrap()).await;

    assert!(queued.is_none());
    assert!(matches!(entry(&bob, &alice, &id(7)), Some(Seen::Owed(_))));
    assert_eq!(queued_for(&bob, &alice), 0);
}

#[tokio::test]
async fn an_acknowledgement_that_finds_the_outbox_full_leaves_the_entry_owed_and_queues_nothing() {
    let (mut alice, mut bob) = bob_accepted_alice().await;
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    let (_, replies) = open_in(&bob, &mut inbox, &sealed).unwrap();
    super::delivery_ack::fill_the_acknowledgement_share(&bob).await;

    let queued = queue_ack(&bob, &mut alice, replies.ack.unwrap()).await;

    assert!(queued.is_none(), "the acknowledgement share is full");
    assert!(matches!(entry(&bob, &alice, &id(7)), Some(Seen::Owed(_))));
    assert_eq!(queued_for(&bob, &alice), 0);
}

#[tokio::test]
async fn a_duplicate_of_a_shown_entry_of_an_accepted_correspondent_is_acknowledged_once_per_copy() {
    let (mut alice, mut bob) = bob_accepted_alice().await;
    let first = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let again = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let once_more = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    let (_, replies) = open_in(&bob, &mut inbox, &first).unwrap();
    queue_ack(&bob, &mut alice, replies.ack.unwrap())
        .await
        .unwrap();

    assert!(matches!(
        open_in(&bob, &mut inbox, &again),
        Err(ReceiveError::AlreadyShown)
    ));
    let due = inbox
        .take_duplicate_ack()
        .expect("one acknowledgement for the copy");
    assert!(inbox.take_duplicate_ack().is_none(), "taken once");
    assert!(queue_ack(&bob, &mut alice, due).await.is_some());

    // The next copy is a copy of its own: one more, never more than one per copy.
    assert!(matches!(
        open_in(&bob, &mut inbox, &once_more),
        Err(ReceiveError::AlreadyShown)
    ));
    assert!(inbox.take_duplicate_ack().is_some());
    assert!(matches!(
        entry(&bob, &alice, &id(7)),
        Some(Seen::Shown { .. })
    ));
}

#[tokio::test]
async fn a_duplicate_of_an_owed_entry_sends_nothing() {
    let (alice, mut bob) = established().await;
    with_mailbox(&bob, b"public");
    bob.profile.accept_request_for_a_test(&alice.account_id());
    let first = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let again = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    open_in(&bob, &mut inbox, &first).unwrap();
    assert!(matches!(entry(&bob, &alice, &id(7)), Some(Seen::Owed(_))));

    assert!(matches!(
        open_in(&bob, &mut inbox, &again),
        Err(ReceiveError::AlreadyShown)
    ));

    assert!(
        inbox.take_duplicate_ack().is_none(),
        "the settle owns an owed entry"
    );
    assert!(matches!(entry(&bob, &alice, &id(7)), Some(Seen::Owed(_))));
}

#[tokio::test]
async fn a_duplicate_from_an_account_that_is_not_accepted_is_acknowledged_by_nobody() {
    let (alice, mut bob) = established().await;
    let first = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let again = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    let (_, replies) = open_in(&bob, &mut inbox, &first).unwrap();
    assert!(replies.ack.is_none());
    assert!(matches!(entry(&bob, &alice, &id(7)), Some(Seen::Owed(_))));

    assert!(matches!(
        open_in(&bob, &mut inbox, &again),
        Err(ReceiveError::AlreadyShown)
    ));

    assert!(inbox.take_duplicate_ack().is_none());
}

#[tokio::test]
async fn a_message_request_read_and_not_accepted_is_shown_once_when_its_copy_is_sealed_again() {
    let (alice, mut bob) = established().await;
    let request = send_id(&alice, &mut bob, b"may I?", id(7)).await;
    let resealed = send_id(&alice, &mut bob, b"may I?", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    assert_eq!(
        open_in(&bob, &mut inbox, &request).unwrap().0.as_slice(),
        b"may I?"
    );

    let second = open_in(&bob, &mut inbox, &resealed);

    assert!(matches!(second, Err(ReceiveError::AlreadyShown)));
    assert!(inbox.take_duplicate_ack().is_none());
    assert_eq!(
        request_texts(&bob, &alice),
        [b"first".to_vec(), b"may I?".to_vec()]
    );
}

#[tokio::test]
async fn a_re_acknowledgement_that_cannot_be_queued_turns_the_shown_entry_into_an_owed_one() {
    let (mut alice, mut bob) = bob_accepted_alice().await;
    let first = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let again = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    // The acknowledgement of the first copy is queued, so the entry is in the shown form.
    let (_, replies) = open_in(&bob, &mut inbox, &first).unwrap();
    queue_ack(&bob, &mut alice, replies.ack.unwrap())
        .await
        .unwrap();
    assert!(matches!(
        entry(&bob, &alice, &id(7)),
        Some(Seen::Shown { .. })
    ));
    assert!(matches!(
        open_in(&bob, &mut inbox, &again),
        Err(ReceiveError::AlreadyShown)
    ));
    let seen_at = first_seen(entry(&bob, &alice, &id(7)));
    // The share of the queue for acknowledgements is full when the re-acknowledgement is sealed.
    super::delivery_ack::fill_the_rest_of_the_acknowledgement_share(&bob, 1).await;

    let queued = queue_ack(&bob, &mut alice, inbox.take_duplicate_ack().unwrap()).await;

    assert!(queued.is_none());
    match entry(&bob, &alice, &id(7)) {
        Some(Seen::Owed(owed)) => assert_eq!(owed.first_seen(), seen_at),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn an_owed_entry_settles_once_a_grant_is_held_and_not_again_after_a_restart() {
    let (alice, mut bob) = established().await;
    let mut alice = alice;
    with_mailbox(&bob, b"public");
    bob.profile.accept_request_for_a_test(&alice.account_id());
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    open(&bob, &sealed).unwrap();
    // The first text of the session, read before the acceptance, is owed too.
    assert_eq!(
        bob.profile.owed_acks(None).len(),
        2,
        "owed, and the grant is not needed to list it"
    );
    assert!(
        queue_ack(&bob, &mut alice, bob.profile.owed_acks(None).remove(0))
            .await
            .is_none()
    );

    holds_grant_of(&bob, &alice);
    let due = bob.profile.owed_acks(Some(&alice.account_id()));
    assert_eq!(due.len(), 2);
    for due in due {
        assert!(queue_ack(&bob, &mut alice, due).await.is_some());
    }

    assert!(matches!(
        entry(&bob, &alice, &id(7)),
        Some(Seen::Shown { .. })
    ));
    bob.restart();
    assert!(
        bob.profile.owed_acks(None).is_empty(),
        "settled once, across a reopen"
    );
    assert_eq!(queued_for(&bob, &alice), 1);
}

#[tokio::test]
async fn an_owed_entry_whose_device_no_longer_holds_its_key_is_settled_with_nothing_sent() {
    let (alice, bob) = established().await;
    with_mailbox(&bob, b"public");
    bob.profile.accept_request_for_a_test(&alice.account_id());
    holds_grant_of(&bob, &alice);
    let name = pigeon_store::seen_messages::owed_row_name(&alice.account_id(), &id(7));
    // An owed entry of another network for device 1 of Alice, for a key she does not hold.
    let mut value = vec![0x03];
    value.extend_from_slice(&5_u64.to_be_bytes());
    value.extend_from_slice(&6_u64.to_be_bytes());
    value.extend_from_slice(&[0xEE; 32]);
    value.push(alice.account.device_id().get());
    value.push(7);
    value.extend_from_slice(b"another");
    bob.plant_row_at(&name, &value);

    let due = bob.profile.owed_acks(None);

    // The one left is the entry of the first text of the session, written for her real key.
    assert_eq!(
        due.len(),
        1,
        "no acknowledgement goes to a key it was not owed to"
    );
    assert_eq!(
        entry(&bob, &alice, &id(7)),
        Some(Seen::Shown {
            first_seen: 5,
            sender_time_ms: 6
        })
    );
    assert_eq!(queued_for(&bob, &alice), 0);
}

#[tokio::test]
async fn owed_acknowledgements_are_listed_in_the_order_of_their_names() {
    let (alice, mut bob) = established().await;
    let carol = party("carol", 3).await;
    for peer in [&alice, &carol] {
        bob.profile.accept_request_for_a_test(&peer.account_id());
    }
    let _ = &mut bob;
    // Carol's contact is stored by the records she attaches to a first message.
    let mut carol = carol;
    send(&bob, &mut carol, b"lost").await.unwrap();
    let first = send_id(&carol, &mut bob, b"from carol", id(3)).await;
    open(&bob, &first).unwrap();
    for number in [9, 4, 6] {
        let sealed = send_id(&alice, &mut bob, b"text", id(number)).await;
        open(&bob, &sealed).unwrap();
    }

    let due = bob.profile.owed_acks(None);

    let mut accounts: Vec<[u8; 32]> = vec![
        *alice.account_id().as_bytes(),
        *carol.account_id().as_bytes(),
    ];
    accounts.sort_unstable();
    let listed: Vec<[u8; 32]> = due
        .iter()
        .map(|due| *due.sender().account_id().as_bytes())
        .collect();
    // Three texts of Alice and one of Carol, and the first text of the session of Alice.
    assert_eq!(listed.len(), 5);
    let mut ordered = listed.clone();
    ordered.sort_unstable();
    assert_eq!(listed, ordered, "accounts in name order");
    assert_eq!(listed.first(), accounts.first());
}

#[tokio::test]
async fn no_history_delete_removes_a_seen_id_and_no_sweep_removes_a_history_row() {
    let (alice, mut bob) = established().await;
    bob.profile.accept_request_for_a_test(&alice.account_id());
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    open(&bob, &sealed).unwrap();
    assert_eq!(texts(&bob, &alice).len(), 2);

    bob.profile
        .delete_history_crypto(&alice.account_id())
        .unwrap();

    assert_eq!(texts(&bob, &alice), Vec::<Vec<u8>>::new());
    assert!(entry(&bob, &alice, &id(7)).is_some(), "the seen id stays");
    let sealed = send_id(&alice, &mut bob, b"later", id(8)).await;
    open(&bob, &sealed).unwrap();
    sweep(&bob.profile.database, u64::MAX).unwrap();
    assert_eq!(
        texts(&bob, &alice),
        [b"later".to_vec()],
        "the sweep leaves the history"
    );
    assert!(entry(&bob, &alice, &id(8)).is_none());
}

#[tokio::test]
async fn deleting_a_contact_keeps_the_seen_id_of_it_and_settles_what_it_was_owed() {
    let (alice, mut bob) = established().await;
    with_mailbox(&bob, b"public");
    bob.profile.accept_request_for_a_test(&alice.account_id());
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    open(&bob, &sealed).unwrap();
    let held = entry(&bob, &alice, &id(7));
    assert!(matches!(held, Some(Seen::Owed(_))), "{held:?}");

    bob.profile.delete_contact(&alice.account_id()).unwrap();

    let after = entry(&bob, &alice, &id(7));
    let Some(Seen::Shown {
        first_seen,
        sender_time_ms,
    }) = after
    else {
        panic!("the id stays, settled: {after:?}");
    };
    let Some(Seen::Owed(owed)) = held else {
        unreachable!("asserted above");
    };
    assert_eq!(
        (first_seen, sender_time_ms),
        (owed.first_seen(), owed.sender_time_ms()),
        "the same time of first sight and sender time"
    );
}

#[tokio::test]
async fn a_text_whose_id_cannot_be_recorded_is_still_shown_and_acknowledged_by_nobody() {
    let (alice, mut bob) = established().await;
    with_mailbox(&bob, b"public");
    bob.profile.accept_request_for_a_test(&alice.account_id());
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let name = pigeon_store::seen_messages::shown_row_name(&alice.account_id(), &id(7));
    let planted = std::rc::Rc::new(std::cell::Cell::new(false));
    // The record becomes unreadable after the lookup and before the insert.
    let _gap = {
        let (path, seed) = (bob.directory.path().join("profile.db"), bob.seed.clone());
        let planted = std::rc::Rc::clone(&planted);
        fault_hook::before_write(move || {
            let other = Profile::sharing_the_file(|| {
                Profile::open_or_create(&path, PASSWORD.as_bytes(), &seed)
            })
            .unwrap();
            super::plant_row_in(&other, &name, &[0x01]);
            planted.set(true);
        })
    };
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));

    let (received, replies) = open_in(&bob, &mut inbox, &sealed).unwrap();

    assert!(planted.get());
    assert_eq!(received.as_slice(), b"hello", "the text is not lost");
    assert!(replies.ack.is_none(), "no entry, nothing to acknowledge");
}

#[tokio::test]
async fn the_handler_of_the_receiver_hands_over_the_acknowledgement_of_a_copy_it_refuses() {
    use crate::messenger::{Opens, ProfileOpens};

    let (mut alice, mut bob) = bob_accepted_alice().await;
    let first = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let again = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut opens = ProfileOpens::new(
        bob.profile
            .inbox(clock())
            .reading(&bob.profile.use_for_tests(b"public")),
    );

    opens
        .open(&bob.account, &first, BlobSource::Mailbox)
        .unwrap();
    let due = opens.take_replies().ack.expect("the text is acknowledged");
    assert!(queue_ack(&bob, &mut alice, due).await.is_some());
    let refused = opens.open(&bob.account, &again, BlobSource::Mailbox);

    assert!(matches!(refused, Err(ReceiveError::AlreadyShown)));
    let replies = opens.take_replies();
    assert!(replies.held.is_none(), "a refused copy holds no grant");
    assert!(replies.answer.is_none(), "a refused copy gets no answer");
    assert!(replies.granted.is_none(), "a refused copy grants nothing");
    let due = replies
        .ack
        .expect("the copy of a shown text is acknowledged again");
    assert_eq!(due.sender().account_id(), &alice.account_id());
    assert!(opens.take_replies().ack.is_none(), "handed over once");
}
