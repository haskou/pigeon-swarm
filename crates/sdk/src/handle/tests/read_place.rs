// SPDX-License-Identifier: AGPL-3.0-only
//! The place up to which the user read a conversation, through the owned handle: what the list of
//! conversations counts after a mark, what a mark refuses, and that it asks no node. Received
//! messages are written through the received-message writer of the profile, for a sender that a
//! fetched list confirmed. What a mark reads and writes in the store is tested in `pigeon-store`.

use pigeon_core::outbox::MessageId;
use pigeon_crypto::{account::AccountId as CryptoAccountId, mothers, work_count};
use pigeon_store::local_names::LocalName;

use super::{
    contact_list::{added, of, running},
    fixture::{Home, within},
};
use crate::{
    Profile,
    handle::{
        ContactTrustState, ConversationListPageSize, ConversationPage, ConversationRow, Handle,
        HandleError, HistoryPage, HistoryPageSize, MessagePlace, PreviewLength,
    },
    identifiers::AccountId,
    test_profile_net::Peer,
};

const SEED_F: &[u8; 64] = &[b'1'; 64];
const SEED_G: &[u8; 64] = &[b'2'; 64];

/// Writes a received message of each of `texts` from `peer`, oldest first.
fn receive(profile: &Profile, peer: &Peer, texts: &[&str]) {
    for text in texts {
        let id = MessageId::fresh();
        assert!(profile.receive_text_for_a_test(&peer.account_id(), id, text.as_bytes()));
    }
}

/// A profile file with the contact of `SEED_F` and a received message of each of `texts`.
fn home_with_received(texts: &[&str]) -> (Home, Peer) {
    let home = Home::new();
    let profile = (home.opener())().unwrap();
    let peer = added(&profile, SEED_F);
    receive(&profile, &peer, texts);
    (home, peer)
}

/// The place of the one message of a profile, for a test that only needs a place.
pub(super) fn a_place() -> MessagePlace {
    let (home, peer) = home_with_received(&["text"]);
    let profile = home.open_here().unwrap();
    let stored = profile.history_page(&peer.account_id(), None, 1).unwrap();
    place_of(&HistoryPage::of(stored), "text")
}

async fn page(handle: &Handle, account: &AccountId) -> HistoryPage {
    handle
        .history_page(account, None, HistoryPageSize::default())
        .await
        .unwrap()
}

/// The place of the message that `page` shows with `text`.
fn place_of(page: &HistoryPage, text: &str) -> MessagePlace {
    let found = page
        .messages()
        .iter()
        .find(|message| message.text() == text.as_bytes());
    found.unwrap().place()
}

async fn list(handle: &Handle, rows: usize) -> ConversationPage {
    let size = ConversationListPageSize::new(rows).unwrap();
    handle
        .conversations(None, size, PreviewLength::default())
        .await
        .unwrap()
}

/// The unread messages of each row of the list, in its order.
async fn unread(handle: &Handle) -> Vec<u64> {
    let page = list(handle, 16).await;
    page.rows().iter().map(ConversationRow::unread).collect()
}

#[tokio::test]
async fn the_list_counts_received_messages_after_the_place() {
    within(async {
        let (home, peer) = home_with_received(&["one", "two", "three"]);
        let profile = home.reopened().await;
        assert_eq!(profile.record_sent_text(&peer.account_id(), b"mine"), None);
        drop(profile);
        let (handle, _script) = running(&home).await;
        assert_eq!(unread(&handle).await, [3], "the own message is not counted");
        let shown = page(&handle, &of(&peer)).await;

        let marked = handle.mark_conversation_read(&of(&peer), place_of(&shown, "two"));
        marked.await.unwrap();
        assert_eq!(unread(&handle).await, [1]);

        let late = handle.mark_conversation_read(&of(&peer), place_of(&shown, "one"));
        late.await.unwrap();
        assert_eq!(unread(&handle).await, [1], "the place never moves back");
        handle.close().await.unwrap();

        let (handle, _script) = running(&home).await;
        assert_eq!(unread(&handle).await, [1], "after a reopen");
        let marked = handle.mark_conversation_read(&of(&peer), place_of(&shown, "mine"));
        marked.await.unwrap();
        assert_eq!(unread(&handle).await, [0]);
    })
    .await;
}

#[tokio::test]
async fn a_second_copy_of_a_message_counts_once() {
    within(async {
        let (home, peer) = home_with_received(&[]);
        let profile = home.reopened().await;
        let id = MessageId::fresh();
        assert!(profile.receive_text_for_a_test(&peer.account_id(), id, b"hello"));
        assert!(!profile.receive_text_for_a_test(&peer.account_id(), id, b"hello"));
        drop(profile);

        let (handle, _script) = running(&home).await;

        assert_eq!(unread(&handle).await, [1]);
    })
    .await;
}

#[tokio::test]
async fn a_mark_of_a_message_that_is_not_there_is_refused_and_changes_nothing() {
    within(async {
        let (home, peer) = home_with_received(&["one", "two"]);
        let profile = home.reopened().await;
        let (other, empty) = (added(&profile, SEED_G), mothers::provisioning_b());
        receive(&profile, &other, &["theirs"]);
        let empty = added(&profile, empty);
        drop(profile);
        let (handle, _script) = running(&home).await;
        let own = place_of(&page(&handle, &of(&peer)).await, "one");
        let theirs = place_of(&page(&handle, &of(&other)).await, "theirs");
        let before = unread(&handle).await;

        for (account, place) in [(of(&peer), theirs), (of(&empty), own), (of(&other), own)] {
            let refused = handle.mark_conversation_read(&account, place).await;
            assert!(
                matches!(refused, Err(HandleError::HistoryMessageUnknown)),
                "{refused:?}"
            );
        }
        assert_eq!(unread(&handle).await, before);

        handle.delete_conversation(&of(&peer)).await.unwrap();
        let refused = handle.mark_conversation_read(&of(&peer), own).await;
        assert!(matches!(refused, Err(HandleError::HistoryMessageUnknown)));
    })
    .await;
}

#[tokio::test]
async fn a_mark_dials_no_node() {
    within(async {
        let (home, peer) = home_with_received(&["one"]);
        let (handle, script) = running(&home).await;
        let place = place_of(&page(&handle, &of(&peer)).await, "one");

        let marked = handle.mark_conversation_read(&of(&peer), place).await;

        marked.unwrap();
        for class in ["own", "outbound", "directory"] {
            assert_eq!(script.dialled_at(class), Vec::<String>::new(), "{class}");
        }
    })
    .await;
}

#[tokio::test]
async fn a_mark_keeps_the_list_cursor_valid() {
    within(async {
        let (home, peer) = home_with_received(&["one"]);
        let profile = home.reopened().await;
        let other = added(&profile, SEED_G);
        receive(&profile, &other, &["theirs"]);
        drop(profile);
        let (handle, _script) = running(&home).await;
        let cursor = list(&handle, 1).await.next_cursor();
        assert!(cursor.is_some());

        for (peer, text) in [(&peer, "one"), (&other, "theirs")] {
            let place = place_of(&page(&handle, &of(peer)).await, text);
            let marked = handle.mark_conversation_read(&of(peer), place).await;
            marked.unwrap();
        }

        let size = ConversationListPageSize::new(1).unwrap();
        let second = handle.conversations(cursor, size, PreviewLength::default());
        assert_eq!(second.await.unwrap().rows().len(), 1);
    })
    .await;
}

#[tokio::test]
async fn an_accepted_request_shows_what_was_not_marked() {
    within(async {
        let home = Home::new();
        let profile = (home.opener())().unwrap();
        let peer = Peer::new(SEED_F);
        let account = peer.account_id();
        let (doc, devices) = (peer.identity_doc(), peer.first_devices());
        profile
            .accept_contact_crypto(&account, &doc, &peer.device_list(1, &devices))
            .unwrap();
        profile
            .write_request_head_for_a_test(&account, 1_800_000_000)
            .unwrap();
        for text in [b"one".as_slice(), b"two"] {
            assert!(profile.keep_request_text_for_a_test(&account, (1, text), true));
        }
        drop(profile);
        let (handle, _script) = running(&home).await;
        assert_eq!(unread(&handle).await, Vec::<u64>::new(), "not in the list");
        handle.close().await.unwrap();

        home.reopened().await.accept_request_for_a_test(&account);

        let (handle, _script) = running(&home).await;
        assert_eq!(unread(&handle).await, [2]);
        let place = place_of(&page(&handle, &of(&peer)).await, "one");
        let marked = handle.mark_conversation_read(&of(&peer), place).await;
        marked.unwrap();
        assert_eq!(unread(&handle).await, [1]);
    })
    .await;
}

/// The local name and the trust state of each row of the list, in its order.
async fn names_and_trust(handle: &Handle) -> Vec<(Option<String>, Option<ContactTrustState>)> {
    let page = list(handle, 16).await;
    page.rows()
        .iter()
        .map(|row| (row.local_name().map(str::to_owned), row.trust()))
        .collect()
}

#[tokio::test]
async fn a_row_carries_the_local_name_and_the_trust_state_of_its_contact() {
    within(async {
        let (home, peer) = home_with_received(&["one"]);
        let account = peer.account_id();
        let (handle, _script) = running(&home).await;
        let plain = (None, Some(ContactTrustState::NotVerified));
        assert_eq!(names_and_trust(&handle).await, [plain]);
        handle.close().await.unwrap();

        let profile = home.reopened().await;
        let name = LocalName::new("Alex").unwrap();
        profile.set_contact_local_name(&account, &name).unwrap();
        profile.set_trust_state_for_tests(&account, true, None, None);
        drop(profile);
        let (handle, _script) = running(&home).await;
        let verified = (Some("Alex".to_owned()), Some(ContactTrustState::Verified));
        assert_eq!(names_and_trust(&handle).await, [verified]);
        handle.close().await.unwrap();

        let profile = home.reopened().await;
        let other_key = [7; pigeon_crypto::identity_pq::PQ_PUBLIC_KEY_LEN];
        profile.set_trust_state_for_tests(&account, true, Some(&other_key), None);
        drop(profile);
        let (handle, _script) = running(&home).await;
        let shown = names_and_trust(&handle).await;
        assert_eq!(shown[0].1, Some(ContactTrustState::KeysChanged));
    })
    .await;
}

#[tokio::test]
async fn a_damaged_trust_record_gives_a_row_with_no_trust_claim() {
    within(async {
        let (home, peer) = home_with_received(&["one"]);
        let profile = home.reopened().await;
        profile.damage_trust_record_for_tests(&peer.account_id());
        profile.damage_local_name_for_tests(&peer.account_id());
        drop(profile);

        let (handle, _script) = running(&home).await;

        assert_eq!(names_and_trust(&handle).await, [(None, None)]);
    })
    .await;
}

#[test]
fn a_page_of_the_list_checks_no_signature_and_no_device_key() {
    let (home, peer) = home_with_received(&["one"]);
    let profile = home.open_here().unwrap();
    let account: CryptoAccountId = peer.account_id();
    let name = LocalName::new("Alex").unwrap();
    profile.set_contact_local_name(&account, &name).unwrap();
    profile.set_trust_state_for_tests(&account, true, None, None);
    work_count::reset();

    let listed = profile.conversation_list(0, 16).unwrap();

    let work = work_count::take();
    let row = &listed.rows()[0];
    assert!(row.local_name().is_some() && row.trust().unwrap().verified());
    assert_eq!(work.classical_signature_checks, 0);
    assert_eq!(work.post_quantum_signature_checks, 0);
    assert_eq!(
        work.canonical_key_checks, 1,
        "the identity key, which gives the account of the row"
    );
}
