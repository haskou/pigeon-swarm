// SPDX-License-Identifier: AGPL-3.0-only
//! The cut of a page of the contacts to send, on values with no profile: the order is the one the
//! caller gave, a page ends where its size says, and a cursor made at another order is refused.
//! The read of a real profile is in the sessions tests of the profile.

use pigeon_crypto::mothers;
use pigeon_store::outbox::ToSendKinds as StoredKinds;

use super::{ToSendPage, ToSendRow};
use crate::{
    handle::{ContactListPageSize, HandleError, contact_list::Revisions},
    identifiers::AccountId,
    messenger::ToSendKinds,
};

const OWNER: u64 = 3;

fn accounts() -> [AccountId; 5] {
    let mut accounts = [
        *mothers::account_keys_a().unwrap().account_id(),
        *mothers::account_keys_b().unwrap().account_id(),
        *mothers::account_keys_c().unwrap().account_id(),
        *mothers::account_keys_d().unwrap().account_id(),
        *mothers::account_keys_e().unwrap().account_id(),
    ];
    accounts.sort_by_key(|account| *account.as_bytes());
    accounts.map(AccountId::from_crypto)
}

fn kinds(queued: bool, kept: bool, awaiting: bool) -> ToSendKinds {
    ToSendKinds::of(StoredKinds {
        queued,
        kept,
        awaiting,
    })
}

fn listed(accounts: &[AccountId]) -> Vec<(AccountId, ToSendKinds)> {
    accounts
        .iter()
        .map(|account| (*account, kinds(true, false, false)))
        .collect()
}

fn size(rows: usize) -> ContactListPageSize {
    ContactListPageSize::new(rows).unwrap()
}

fn who(page: &ToSendPage) -> Vec<AccountId> {
    page.rows().iter().map(ToSendRow::account_id).collect()
}

#[test]
fn a_walk_of_pages_gives_every_contact_once_in_the_given_order() {
    let all = accounts();
    let mut revisions = Revisions::new(OWNER);
    let mut walked = Vec::new();
    let mut cursor = None;
    for _ in 0..all.len() {
        let page = ToSendPage::of(listed(&all), cursor, size(2), &mut revisions).unwrap();
        walked.extend(who(&page));
        cursor = page.next_cursor();
        if cursor.is_none() {
            break;
        }
    }

    assert_eq!(cursor, None, "the walk has an end");
    assert_eq!(walked, all);
}

#[test]
fn a_page_hands_its_rows_out_in_the_order_of_the_list() {
    let all = accounts();
    let mut revisions = Revisions::new(OWNER);
    let page = ToSendPage::of(listed(&all), None, size(3), &mut revisions).unwrap();

    let rows = page.into_rows();

    assert_eq!(
        rows.iter().map(ToSendRow::account_id).collect::<Vec<_>>(),
        all[..3]
    );
}

#[test]
fn a_page_carries_the_kinds_of_each_row() {
    let all = accounts();
    let mut revisions = Revisions::new(OWNER);
    let listing = vec![
        (all[0], kinds(true, false, false)),
        (all[1], kinds(false, true, true)),
    ];

    let page = ToSendPage::of(listing, None, size(10), &mut revisions).unwrap();

    let [first, second] = page.rows() else {
        panic!("two rows")
    };
    assert_eq!(first.kinds(), kinds(true, false, false));
    assert_eq!(second.kinds(), kinds(false, true, true));
    assert!(page.next_cursor().is_none());
}

#[test]
fn an_empty_list_is_an_empty_page_with_no_cursor() {
    let mut revisions = Revisions::new(OWNER);

    let page = ToSendPage::of(Vec::new(), None, size(10), &mut revisions).unwrap();

    assert!(page.rows().is_empty());
    assert!(page.next_cursor().is_none());
}

#[test]
fn a_cursor_made_at_another_order_is_refused_and_gives_no_row() {
    let all = accounts();
    let mut revisions = Revisions::new(OWNER);
    let first = ToSendPage::of(listed(&all), None, size(2), &mut revisions).unwrap();
    let cursor = first.next_cursor().unwrap();

    // A contact has nothing left: the order changed.
    let refused = ToSendPage::of(listed(&all[1..]), Some(cursor), size(2), &mut revisions);

    assert!(matches!(refused, Err(HandleError::ToSendChanged)));
}

#[test]
fn a_cursor_holds_while_only_the_kinds_change() {
    let all = accounts();
    let mut revisions = Revisions::new(OWNER);
    let first = ToSendPage::of(listed(&all), None, size(2), &mut revisions).unwrap();
    let cursor = first.next_cursor().unwrap();
    let changed: Vec<_> = all
        .iter()
        .map(|account| (*account, kinds(false, false, true)))
        .collect();

    let next = ToSendPage::of(changed, Some(cursor), size(2), &mut revisions).unwrap();

    assert_eq!(who(&next), all[2..4]);
}

#[test]
fn a_cursor_of_another_owner_thread_is_refused() {
    let all = accounts();
    let first = ToSendPage::of(listed(&all), None, size(2), &mut Revisions::new(OWNER)).unwrap();
    let cursor = first.next_cursor().unwrap();

    let refused = ToSendPage::of(
        listed(&all),
        Some(cursor),
        size(2),
        &mut Revisions::new(OWNER + 1),
    );

    assert!(matches!(refused, Err(HandleError::ToSendChanged)));
}
