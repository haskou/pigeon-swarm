// SPDX-License-Identifier: AGPL-3.0-only
//! The message requests through the owned handle: the list apart from the contacts, newest first
//! and page by page, the delete of one request and of many, and the setting that refuses the
//! first messages of strangers. The accounts, their records
//! and their profiles are really signed, the requests are the rows a first message leaves (a
//! contact record and a head, no correspondent record), and the node is the connector double, which
//! no call may reach. How a first message becomes a request is in
//! `profile/sessions/first_message/tests/sessions/message_requests`.

mod close;
mod cost;
mod named;
mod pages;

use pigeon_crypto::mothers;
use pigeon_store::contacts::SignedRecord;

use super::{
    contact_list::{hold_profile, home_with, of, running},
    fixture::{Home, within},
    net::Script,
};
use crate::{
    ContactTrustState, Profile,
    error::DeleteRequestError,
    handle::{
        ContactListPageSize, ContactRow, DeletedMessageRequests, Handle, HandleError,
        MAX_MESSAGE_REQUEST_PAGE_SIZE, MessageRequestName, MessageRequestPage,
        MessageRequestPageSize, MessageRequestPageSizeError, MessageRequestRow,
    },
    identifiers::AccountId,
    test_profile_net::Peer,
    text_display::lowercase_hex,
};

const SEED_F: &[u8; 64] = &[b'1'; 64];
const SEED_G: &[u8; 64] = &[b'2'; 64];

/// The unix seconds the first request is first seen at.
pub(super) const FIRST_SEEN: u64 = 1_800_000_000;

/// The account of `seed` as a request first seen at `first_seen`: the contact its first message made,
/// really signed, and the head of the request. No correspondent record, no profile.
pub(super) fn requested(profile: &Profile, seed: &[u8; 64], first_seen: u64) -> Peer {
    let peer = Peer::new(seed);
    let (doc, list) = (
        peer.identity_doc(),
        peer.device_list(1, &peer.first_devices()),
    );
    profile
        .accept_contact_crypto(&peer.account_id(), &doc, &list)
        .unwrap();
    profile
        .write_request_head_for_a_test(&peer.account_id(), first_seen)
        .unwrap();
    peer
}

/// As [`requested`], with a profile of `name` that the account signed held for it.
fn requested_as(profile: &Profile, seed: &[u8; 64], first_seen: u64, name: &str) -> Peer {
    let peer = requested(profile, seed, first_seen);
    hold_profile(profile, &peer, peer.profile(1, name, ""));
    peer
}

/// The account of `seed` as a contact the user added.
fn added(profile: &Profile, seed: &[u8; 64]) -> Peer {
    let peer = Peer::new(seed);
    let (doc, list) = (
        peer.identity_doc(),
        peer.device_list(1, &peer.first_devices()),
    );
    profile
        .add_contact_from_answers(&peer.account_id(), &[(doc.as_slice(), list.as_slice())])
        .unwrap();
    peer
}

fn size(rows: usize) -> MessageRequestPageSize {
    MessageRequestPageSize::new(rows).unwrap()
}

/// The accounts of a page, in its order.
fn accounts(page: &MessageRequestPage) -> Vec<AccountId> {
    page.rows()
        .iter()
        .map(MessageRequestRow::account_id)
        .collect()
}

/// Every page of the list in pages of `rows`, from the first to the one with no cursor.
async fn walk(handle: &Handle, rows: usize) -> Vec<MessageRequestPage> {
    let mut pages = Vec::new();
    let mut cursor = None;
    loop {
        assert!(pages.len() < 100, "the walk has no end");
        let page = handle.message_requests(cursor, size(rows)).await.unwrap();
        cursor = page.next_cursor();
        pages.push(page);
        if cursor.is_none() {
            return pages;
        }
    }
}

/// The names of the requests that have a row, of the whole list.
async fn listed_names(handle: &Handle) -> Vec<MessageRequestName> {
    walk(handle, 16)
        .await
        .iter()
        .flat_map(MessageRequestPage::rows)
        .map(MessageRequestRow::request_name)
        .collect()
}

/// Whether `result` is the refusal of a delete that the typed error `expected` names.
fn refused_as<T>(result: &Result<T, HandleError>, expected: &DeleteRequestError) -> bool {
    matches!(result, Err(HandleError::DeleteRequest(found)) if found == expected)
}

/// The names of every row of the profile file that holds the hex of `account`.
fn rows_naming(profile: &Profile, account: &AccountId) -> Vec<String> {
    let digits = lowercase_hex(account.as_bytes());
    profile.row_names_holding_for_a_test(&digits)
}

#[tokio::test]
async fn a_profile_with_no_request_lists_an_empty_page_with_no_cursor() {
    within(async {
        let home = home_with(|profile| {
            added(profile, mothers::provisioning_b());
        });
        let (handle, _script) = running(&home).await;

        let page = handle.message_requests(None, size(10)).await.unwrap();

        assert!(page.rows().is_empty(), "a contact is no request");
        assert_eq!(page.next_cursor(), None);
        assert_eq!((page.total(), page.unreadable()), (0, 0));
    })
    .await;
}

#[tokio::test]
async fn the_list_holds_the_requests_newest_first_and_never_a_contact_or_a_message_text() {
    within(async {
        let (mut old, mut new, mut tied_low, mut tied_high) = (None, None, None, None);
        let home = home_with(|profile| {
            added(profile, mothers::provisioning_b());
            old = Some(requested(profile, mothers::provisioning_c(), FIRST_SEEN));
            new = Some(requested(
                profile,
                mothers::provisioning_d(),
                FIRST_SEEN + 50,
            ));
            let (one, other) = (
                requested(profile, mothers::provisioning_e(), FIRST_SEEN + 20),
                requested(profile, SEED_F, FIRST_SEEN + 20),
            );
            let (low, high) = if one.account_id().as_bytes() < other.account_id().as_bytes() {
                (one, other)
            } else {
                (other, one)
            };
            (tied_low, tied_high) = (Some(low), Some(high));
        });
        let (handle, _script) = running(&home).await;

        let page = handle.message_requests(None, size(10)).await.unwrap();

        let expected: Vec<AccountId> = [new, tied_low, tied_high, old]
            .into_iter()
            .map(|peer| of(&peer.unwrap()))
            .collect();
        assert_eq!(
            accounts(&page),
            expected,
            "newest first, a tie by the bytes of the account"
        );
        let seen: Vec<u64> = page
            .rows()
            .iter()
            .map(MessageRequestRow::first_seen)
            .collect();
        assert_eq!(
            seen,
            [
                FIRST_SEEN + 50,
                FIRST_SEEN + 20,
                FIRST_SEEN + 20,
                FIRST_SEEN
            ]
        );
        assert_eq!((page.total(), page.unreadable()), (4, 0));
        assert_eq!(page.next_cursor(), None);
        let contacts = handle
            .contact_list(None, ContactListPageSize::default())
            .await
            .unwrap();
        assert_eq!(
            contacts.rows().len(),
            1,
            "the contact list holds the contact only"
        );
    })
    .await;
}

#[tokio::test]
async fn a_name_is_shown_only_from_a_held_profile_that_verifies_and_draws_something() {
    within(async {
        let (mut named, mut blank, mut bare, mut forged) = (None, None, None, None);
        let home = home_with(|profile| {
            named = Some(requested_as(profile, mothers::provisioning_b(), 1, "Bob"));
            blank = Some(requested_as(
                profile,
                mothers::provisioning_c(),
                2,
                " \u{3000} ",
            ));
            bare = Some(requested(profile, mothers::provisioning_d(), 3));
            // A profile signed by another account's keys: it does not verify for this contact.
            let peer = requested(profile, mothers::provisioning_e(), 4);
            let other = Peer::new(SEED_G);
            let record = SignedRecord::new(1, other.profile(1, "Mallory", "")).unwrap();
            profile
                .hold_contact_profile(&peer.account_id(), None, &record)
                .unwrap();
            forged = Some(peer);
        });
        let (handle, _script) = running(&home).await;

        let page = handle.message_requests(None, size(10)).await.unwrap();

        let name_of = |peer: &Option<Peer>| {
            let account = of(peer.as_ref().unwrap());
            let row = page
                .rows()
                .iter()
                .find(|row| row.account_id() == account)
                .unwrap();
            row.display_name().map(str::to_owned)
        };
        assert_eq!(name_of(&named).as_deref(), Some("Bob"));
        assert_eq!(
            name_of(&blank),
            None,
            "a name that draws nothing is no name"
        );
        assert_eq!(name_of(&bare), None, "no held profile, no name");
        assert_eq!(
            name_of(&forged),
            None,
            "a profile that does not verify gives no name"
        );
        assert!(
            page.rows()
                .iter()
                .all(|row| row.trust() == ContactTrustState::NotVerified)
        );
    })
    .await;
}

#[tokio::test]
async fn pages_of_two_hold_each_request_once_and_say_how_many_there_are() {
    within(async {
        let mut planted = Vec::new();
        let home = home_with(|profile| {
            for (index, seed) in [
                mothers::provisioning_b(),
                mothers::provisioning_c(),
                mothers::provisioning_d(),
                mothers::provisioning_e(),
                SEED_F,
            ]
            .into_iter()
            .enumerate()
            {
                let first_seen = FIRST_SEEN + u64::try_from(index).unwrap();
                planted.push(of(&requested(profile, seed, first_seen)));
            }
        });
        let (handle, _script) = running(&home).await;

        let pages = walk(&handle, 2).await;

        let lengths: Vec<usize> = pages.iter().map(|page| page.rows().len()).collect();
        assert_eq!(lengths, [2, 2, 1]);
        assert!(pages.iter().all(|page| page.total() == 5));
        let joined: Vec<AccountId> = pages.iter().flat_map(accounts).collect();
        planted.reverse();
        assert_eq!(
            joined, planted,
            "the pages join to the whole list, newest first"
        );
    })
    .await;
}

#[tokio::test]
async fn a_cursor_is_refused_once_a_request_was_deleted_and_the_walk_from_the_start_holds_the_rest()
{
    within(async {
        let mut second = None;
        let home = home_with(|profile| {
            requested(profile, mothers::provisioning_b(), 1);
            second = Some(requested(profile, mothers::provisioning_c(), 2));
            requested(profile, mothers::provisioning_d(), 3);
        });
        let (handle, _script) = running(&home).await;
        let first = handle.message_requests(None, size(2)).await.unwrap();
        assert!(first.next_cursor().is_some());

        handle
            .delete_message_request(&of(&second.unwrap()))
            .await
            .unwrap();
        let stale = handle.message_requests(first.next_cursor(), size(2)).await;

        assert!(matches!(stale, Err(HandleError::MessageRequestsChanged)));
        let pages = walk(&handle, 2).await;
        assert_eq!(pages.iter().map(|page| page.rows().len()).sum::<usize>(), 2);
    })
    .await;
}

#[tokio::test]
async fn a_cursor_of_another_handle_is_refused() {
    within(async {
        let home = home_with(|profile| {
            requested(profile, mothers::provisioning_b(), 1);
            requested(profile, mothers::provisioning_c(), 2);
        });
        let (earlier, _script) = running(&home).await;
        let cursor = earlier
            .message_requests(None, size(1))
            .await
            .unwrap()
            .next_cursor();
        assert!(cursor.is_some());
        earlier.close().await.unwrap();
        let (handle, _script) = running(&home).await;

        let read = handle.message_requests(cursor, size(1)).await;

        assert!(matches!(read, Err(HandleError::MessageRequestsChanged)));
    })
    .await;
}

#[test]
fn a_page_size_is_one_to_sixteen_requests() {
    assert_eq!(MAX_MESSAGE_REQUEST_PAGE_SIZE, 16);
    assert_eq!(MessageRequestPageSize::new(1).unwrap().rows(), 1);
    assert_eq!(MessageRequestPageSize::new(16).unwrap().rows(), 16);
    for rows in [0, 17, usize::MAX] {
        assert_eq!(
            MessageRequestPageSize::new(rows),
            Err(MessageRequestPageSizeError::OutOfRange),
            "{rows}"
        );
    }
}

#[tokio::test]
async fn a_request_whose_trust_record_is_malformed_is_counted_and_not_listed() {
    within(async {
        let home = home_with(|profile| {
            requested(profile, mothers::provisioning_b(), 1);
            let peer = requested(profile, mothers::provisioning_c(), 2);
            profile.damage_trust_record_for_tests(&peer.account_id());
        });
        let (handle, _script) = running(&home).await;

        let page = handle.message_requests(None, size(10)).await.unwrap();

        assert_eq!(page.rows().len(), 1);
        assert_eq!(
            (page.total(), page.left_out(), page.unreadable()),
            (2, 1, 0)
        );
    })
    .await;
}

#[tokio::test]
async fn a_page_hands_out_its_rows_in_the_order_it_lists_them() {
    within(async {
        let home = home_with(|profile| {
            requested(profile, mothers::provisioning_b(), FIRST_SEEN);
            requested(profile, mothers::provisioning_c(), FIRST_SEEN + 9);
        });
        let (handle, _script) = running(&home).await;
        let page = handle.message_requests(None, size(10)).await.unwrap();
        let listed = accounts(&page);

        let rows = page.into_rows();

        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows.iter()
                .map(MessageRequestRow::account_id)
                .collect::<Vec<_>>(),
            listed
        );
    })
    .await;
}

#[tokio::test]
async fn a_request_whose_record_does_not_read_back_is_counted_and_not_listed() {
    within(async {
        let mut damaged = None;
        let home = home_with(|profile| {
            requested(profile, mothers::provisioning_b(), 1);
            damaged = Some(requested(profile, mothers::provisioning_c(), 2));
        });
        let (earlier, _script) = running(&home).await;
        let named = listed_names(&earlier).await;
        earlier.close().await.unwrap();
        let damaged = damaged.unwrap();
        home.reopened()
            .await
            .damage_request_contact_for_a_test(&damaged.account_id());
        let (handle, _script) = running(&home).await;

        let page = handle.message_requests(None, size(10)).await.unwrap();

        assert_eq!(page.rows().len(), 1);
        assert_eq!(
            (page.total(), page.left_out(), page.unreadable()),
            (2, 1, 0)
        );
        assert!(page.left_out_names().is_empty(), "no delete removes it");
        let skipped = handle.delete_message_requests(&named).await.unwrap();
        assert_eq!(
            (skipped.deleted(), skipped.unreadable(), skipped.gone()),
            (1, 1, 0)
        );
        let account = of(&damaged);
        let one = handle.delete_message_request(&account).await;
        assert!(refused_as(&one, &DeleteRequestError::Unreadable));
    })
    .await;
}

#[tokio::test]
async fn deleting_one_request_removes_what_the_device_kept_of_it_and_touches_no_other_account() {
    within(async {
        let (mut gone, mut kept, mut contact) = (None, None, None);
        let home = home_with(|profile| {
            gone = Some(requested_as(profile, mothers::provisioning_b(), 1, "Bob"));
            kept = Some(requested_as(profile, mothers::provisioning_c(), 2, "Cid"));
            contact = Some(added(profile, mothers::provisioning_d()));
        });
        let (gone, kept, contact) = (
            of(&gone.unwrap()),
            of(&kept.unwrap()),
            of(&contact.unwrap()),
        );
        let (handle, _script) = running(&home).await;
        handle.close().await.unwrap();
        let before = {
            let profile = home.reopened().await;
            (
                rows_naming(&profile, &gone),
                rows_naming(&profile, &kept),
                rows_naming(&profile, &contact),
            )
        };
        assert!(
            before.0.len() >= 3,
            "contact, head and profile: {:?}",
            before.0
        );
        let (handle, _script) = running(&home).await;

        handle.delete_message_request(&gone).await.unwrap();

        let page = handle.message_requests(None, size(10)).await.unwrap();
        assert_eq!(accounts(&page), [kept]);
        handle.close().await.unwrap();
        let profile = home.reopened().await;
        assert_eq!(rows_naming(&profile, &gone), Vec::<String>::new());
        assert_eq!(rows_naming(&profile, &kept), before.1);
        assert_eq!(rows_naming(&profile, &contact), before.2);
        assert!(
            profile
                .tombstone_for_a_test(&gone.as_crypto().clone())
                .unwrap()
                .is_none(),
            "a stranger gets no permanent row by being deleted"
        );
    })
    .await;
}

#[tokio::test]
async fn deleting_what_is_no_request_or_not_readable_is_refused_with_a_typed_error_and_changes_nothing()
 {
    within(async {
        let (mut contact, mut stranger, mut damaged) = (None, None, None);
        let home = home_with(|profile| {
            contact = Some(added(profile, mothers::provisioning_b()));
            stranger = Some(Peer::new(mothers::provisioning_c()));
            let peer = requested(profile, mothers::provisioning_d(), 1);
            profile.damage_request_contact_for_a_test(&peer.account_id());
            damaged = Some(peer);
        });
        let contact = of(&contact.unwrap());
        let (handle, _script) = running(&home).await;

        let accepted = handle.delete_message_request(&contact).await;
        let unknown = handle.delete_message_request(&of(&stranger.unwrap())).await;
        let unreadable = handle.delete_message_request(&of(&damaged.unwrap())).await;

        assert!(
            refused_as(&accepted, &DeleteRequestError::NotARequest),
            "a contact with no head"
        );
        assert!(refused_as(&unknown, &DeleteRequestError::NotARequest));
        assert!(refused_as(&unreadable, &DeleteRequestError::Unreadable));
        let contacts = handle
            .contact_list(None, ContactListPageSize::default())
            .await
            .unwrap();
        assert_eq!(contacts.rows().len(), 1, "the contact was not deleted");
    })
    .await;
}

/// A profile with the requests of B and C, a contact D whose history counter does not read back,
/// and the names of both requests, read before the damage.
async fn home_with_a_damaged_counter_of_a_contact() -> (Home, AccountId, Vec<MessageRequestName>) {
    let (mut request, mut contact) = (None, None);
    let home = home_with(|profile| {
        request = Some(requested(profile, mothers::provisioning_b(), 1));
        requested(profile, mothers::provisioning_c(), 2);
        contact = Some(added(profile, mothers::provisioning_d()));
    });
    let (earlier, _script) = running(&home).await;
    let named = listed_names(&earlier).await;
    assert_eq!(named.len(), 2);
    earlier.close().await.unwrap();
    home.reopened()
        .await
        .damage_history_counter_for_a_test(&contact.unwrap().account_id());
    (home, of(&request.unwrap()), named)
}

#[tokio::test]
async fn a_damaged_history_counter_of_a_contact_refuses_the_delete_of_one_by_name_and_keeps_all() {
    within(async {
        let (home, account, _named) = home_with_a_damaged_counter_of_a_contact().await;
        let before = home.reopened().await.rows_for_a_test();
        let (handle, _script) = running(&home).await;

        let one = handle.delete_message_request(&account).await;

        assert!(
            refused_as(&one, &DeleteRequestError::HistoryUnreadable),
            "{one:?}"
        );
        handle.close().await.unwrap();
        assert_eq!(home.reopened().await.rows_for_a_test(), before);
    })
    .await;
}

#[tokio::test]
async fn a_damaged_history_counter_of_a_contact_refuses_the_delete_of_many_by_name_and_keeps_all() {
    within(async {
        let (home, _account, named) = home_with_a_damaged_counter_of_a_contact().await;
        let before = home.reopened().await.rows_for_a_test();
        let (handle, _script) = running(&home).await;

        let many = handle.delete_message_requests(&named).await;

        assert!(
            refused_as(&many, &DeleteRequestError::HistoryUnreadable),
            "{many:?}"
        );
        handle.close().await.unwrap();
        assert_eq!(home.reopened().await.rows_for_a_test(), before);
    })
    .await;
}

#[tokio::test]
async fn naming_every_request_removes_all_keeps_the_contacts_and_a_second_call_finds_none() {
    within(async {
        let mut contact = None;
        let home = home_with(|profile| {
            requested_as(profile, mothers::provisioning_b(), 1, "Bob");
            requested(profile, mothers::provisioning_c(), 2);
            requested(profile, mothers::provisioning_e(), 3);
            contact = Some(added(profile, mothers::provisioning_d()));
        });
        let contact = of(&contact.unwrap());
        let (handle, _script) = running(&home).await;

        let named = listed_names(&handle).await;
        let deleted = handle.delete_message_requests(&named).await.unwrap();
        let again = handle.delete_message_requests(&named).await.unwrap();

        let counts =
            |done: DeletedMessageRequests| (done.deleted(), done.unreadable(), done.gone());
        assert_eq!(counts(deleted), (3, 0, 0));
        assert_eq!(counts(again), (0, 0, 3));
        let page = handle.message_requests(None, size(10)).await.unwrap();
        assert!(page.rows().is_empty());
        let contacts = handle
            .contact_list(None, ContactListPageSize::default())
            .await
            .unwrap();
        assert_eq!(
            contacts
                .rows()
                .iter()
                .map(ContactRow::account_id)
                .collect::<Vec<_>>(),
            [contact]
        );
    })
    .await;
}

#[tokio::test]
async fn an_accepted_contact_is_deleted_by_neither_call() {
    within(async {
        let mut left_behind = None;
        let home = home_with(|profile| {
            left_behind = Some(requested(profile, mothers::provisioning_b(), 1));
        });
        let peer = left_behind.unwrap();
        let account = of(&peer);
        let (earlier, _script) = running(&home).await;
        let named = listed_names(&earlier).await;
        assert_eq!(named.len(), 1);
        earlier.close().await.unwrap();
        {
            // A racing write left the head beside the correspondent record.
            let profile = home.reopened().await;
            profile
                .add_correspondent_crypto(&peer.account_id())
                .unwrap();
            profile
                .write_request_head_for_a_test(&peer.account_id(), 1)
                .unwrap();
        }
        let (handle, _script) = running(&home).await;

        let one = handle.delete_message_request(&account).await;
        let all = handle.delete_message_requests(&named).await.unwrap();
        let page = handle.message_requests(None, size(10)).await.unwrap();

        assert!(refused_as(&one, &DeleteRequestError::Accepted));
        assert_eq!((all.deleted(), all.unreadable(), all.gone()), (0, 0, 1));
        assert!(page.rows().is_empty(), "an accepted account is no request");
        let contacts = handle
            .contact_list(None, ContactListPageSize::default())
            .await
            .unwrap();
        assert_eq!(contacts.rows().len(), 1, "the contact is still there");
    })
    .await;
}

#[tokio::test]
async fn the_list_and_both_deletes_make_no_request_to_any_node() {
    within(async {
        let home = home_with(|profile| {
            requested_as(profile, mothers::provisioning_b(), 1, "Bob");
            requested(profile, mothers::provisioning_c(), 2);
            requested(profile, mothers::provisioning_d(), 3);
        });
        let (handle, script) = running(&home).await;
        let page = handle.message_requests(None, size(1)).await.unwrap();
        let first = page.rows()[0].account_id();
        let named = listed_names(&handle).await;

        handle.delete_message_request(&first).await.unwrap();
        handle.delete_message_requests(&named).await.unwrap();

        assert!(
            handle
                .message_requests(None, size(1))
                .await
                .unwrap()
                .rows()
                .is_empty()
        );
        assert_eq!(Script::count(&script.own_connects), 0);
        assert_eq!(Script::count(&script.outbound_connects), 0);
        assert_eq!(Script::count(&script.directory_connects), 0);
        assert_eq!(Script::count(&script.linking_connects), 0);
        assert_eq!(Script::count(&script.fetches), 0);
        assert_eq!(script.dialled_at("own").len(), 0);
        assert_eq!(script.dialled_at("outbound").len(), 0);
        assert_eq!(script.dialled_at("directory").len(), 0);
    })
    .await;
}

#[tokio::test]
async fn a_closed_handle_answers_closed_to_the_three_calls() {
    within(async {
        let home = Home::new();
        let (handle, _script) = running(&home).await;
        handle.close().await.unwrap();

        let list = handle.message_requests(None, size(1)).await;
        let one = handle
            .delete_message_request(&AccountId::from_crypto(Peer::new(SEED_G).account_id()))
            .await;
        let all = handle.delete_message_requests(&[]).await;

        assert!(matches!(list, Err(HandleError::Closed)));
        assert!(matches!(one, Err(HandleError::Closed)));
        assert!(matches!(all, Err(HandleError::Closed)));
    })
    .await;
}

#[tokio::test]
async fn strangers_are_not_refused_by_default_and_the_setting_is_kept_across_a_reopen() {
    within(async {
        let mut request = None;
        let home = home_with(|profile| {
            request = Some(requested(profile, mothers::provisioning_b(), FIRST_SEEN));
        });
        let (handle, _script) = running(&home).await;
        assert!(!handle.refuses_strangers().await.unwrap());

        handle.set_refuse_strangers(true).await.unwrap();

        assert!(handle.refuses_strangers().await.unwrap());
        handle.close().await.unwrap();
        let (reopened, _script) = running(&home).await;
        assert!(reopened.refuses_strangers().await.unwrap());
        let page = reopened.message_requests(None, size(10)).await.unwrap();
        assert_eq!(
            accounts(&page),
            [of(&request.unwrap())],
            "an open request stays"
        );

        reopened.set_refuse_strangers(false).await.unwrap();

        assert!(!reopened.refuses_strangers().await.unwrap());
    })
    .await;
}

#[tokio::test]
async fn a_damaged_setting_is_a_typed_error_until_it_is_set_again() {
    within(async {
        let home = home_with(Profile::damage_stranger_setting_for_a_test);
        let (handle, _script) = running(&home).await;

        let damaged = handle.refuses_strangers().await;

        assert!(
            matches!(damaged, Err(HandleError::StrangerSettingDamaged)),
            "{damaged:?}"
        );
        handle.set_refuse_strangers(false).await.unwrap();
        assert!(!handle.refuses_strangers().await.unwrap());
    })
    .await;
}
