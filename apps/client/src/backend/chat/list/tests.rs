// SPDX-License-Identifier: AGPL-3.0-only
//! The walk over the pages of the contact list: how far it reads, what it does
//! when the list changes, and how big a page it asks for. The pages here are
//! scripted: a page of the library names contacts and is made by the library
//! alone.

use std::cell::RefCell;

use pigeon_sdk::{ContactAddedBy, ContactHasWritten};

use super::{Listed, Pages, facts_of, one_row, page_size, row_of_held, walk, walk_from_start};
use crate::port::chat::{AddedBy, HasWritten, ListFault};
use crate::port::doubles::block_on;
use crate::port::doubles::chat::contact;

/// What a scripted source gives for the cursor it is asked at.
type Script = Vec<Result<Pages<u8>, ListFault>>;

/// The answer about an account when the store says `held` of it and the read of
/// the row gives `row`, with the accounts whose row was asked.
fn row_of(held: Result<Option<u8>, ()>, row: Result<Option<u8>, ()>) -> (Listed<u8>, Vec<u8>) {
    let asked = RefCell::new(Vec::new());
    let answer = block_on(row_of_held(held, async |account| {
        asked.borrow_mut().push(account);
        one_row(row)
    }));
    (answer, asked.into_inner())
}

#[test]
fn an_account_with_a_stored_row_is_a_contact_and_only_that_account_is_read() {
    let (answer, asked) = row_of(Ok(Some(7)), Ok(Some(1)));
    assert_eq!(answer, Listed::Row(1));
    assert!(answer.may_be_contact());
    assert_eq!(asked, [7]);
}

#[test]
fn an_account_the_store_does_not_hold_or_has_no_row_of_is_no_contact() {
    for (held, asked) in [(None, vec![]), (Some(7), vec![7])] {
        let (answer, read) = row_of(Ok(held), Ok(None));
        assert_eq!(answer, Listed::No, "{held:?}");
        assert!(!answer.may_be_contact(), "{held:?}");
        assert_eq!(read, asked, "{held:?}");
    }
}

#[test]
fn an_account_that_either_read_fails_for_may_be_a_contact() {
    for (held, row) in [(Err(()), Ok(None)), (Ok(Some(7)), Err(()))] {
        let (answer, _) = row_of(held, row);
        assert_eq!(answer, Listed::NotKnown, "{held:?}");
        assert!(answer.may_be_contact(), "{held:?}");
    }
}

#[test]
fn one_contact_that_cannot_be_read_is_not_told_as_no_contact() {
    assert_eq!(one_row::<_, ()>(Ok(Some(1))), Listed::Row(1));
    assert_eq!(one_row::<u8, ()>(Ok(None)), Listed::No);
    assert_eq!(one_row::<u8, ()>(Err(())), Listed::NotKnown);
}

#[test]
fn each_fact_of_the_library_has_a_state_of_its_own() {
    for (library, port) in [
        (ContactAddedBy::Card, AddedBy::Card),
        (ContactAddedBy::Username, AddedBy::Username),
        (ContactAddedBy::Request, AddedBy::Request),
        (ContactAddedBy::NotKnown, AddedBy::NotKnown),
    ] {
        let facts = facts_of(library, ContactHasWritten::Yes);
        assert_eq!(facts.added_by, port);
    }
    for (library, port) in [
        (ContactHasWritten::Yes, HasWritten::Yes),
        (ContactHasWritten::NoneStored, HasWritten::NoneStored),
        (ContactHasWritten::NotKnown, HasWritten::NotKnown),
    ] {
        let facts = facts_of(ContactAddedBy::Card, library);
        assert_eq!(facts.has_written, port);
    }
}

fn page(names: &[(u8, &str)], unreadable: usize, next: Option<u8>) -> Pages<u8> {
    Pages {
        rows: names
            .iter()
            .map(|(byte, name)| contact(*byte, name))
            .collect(),
        unreadable,
        left_out: 0,
        next,
    }
}

/// The accounts, in order, of the rows read.
fn bytes(read: &Pages<u8>) -> Vec<[u8; 32]> {
    read.rows.iter().map(|line| *line.account.bytes()).collect()
}

/// Runs `walk` on `script`, which answers one page per call in order; the
/// cursors the source was asked at come back with the answer.
fn walked(at_least: usize, script: Script) -> (Result<Pages<u8>, ListFault>, Vec<Option<u8>>) {
    let asked = RefCell::new(Vec::new());
    let pages = RefCell::new(script.into_iter());
    let answer = block_on(walk(None, at_least, async |cursor| {
        asked.borrow_mut().push(cursor);
        pages.borrow_mut().next().expect("a page was scripted")
    }));
    (answer, asked.into_inner())
}

#[test]
fn a_read_that_asks_for_no_rows_reads_one_page() {
    let (answer, asked) = walked(0, vec![Ok(page(&[(1, "Ada")], 0, Some(7)))]);
    let read = answer.expect("a page");
    assert_eq!(bytes(&read), [[1; 32]]);
    assert_eq!(read.next, Some(7));
    assert_eq!(asked, [None]);
}

#[test]
fn a_read_goes_on_until_it_has_the_rows_it_asked_for() {
    let (answer, asked) = walked(
        3,
        vec![
            Ok(page(&[(1, "Ada"), (2, "Bruno")], 0, Some(1))),
            Ok(page(&[(3, "Chen"), (4, "Dana")], 0, Some(2))),
            Ok(page(&[(5, "Eve")], 0, None)),
        ],
    );
    let read = answer.expect("pages");
    assert_eq!(bytes(&read), [[1; 32], [2; 32], [3; 32], [4; 32]]);
    // The page that reached the count says where the next one starts.
    assert_eq!(read.next, Some(2));
    assert_eq!(asked, [None, Some(1)]);
}

#[test]
fn a_read_stops_where_the_list_ends_and_keeps_the_count_of_its_last_page() {
    let (answer, asked) = walked(
        50,
        vec![
            Ok(page(&[(1, "Ada")], 2, Some(1))),
            Ok(page(&[(2, "Bruno")], 3, None)),
        ],
    );
    let read = answer.expect("pages");
    assert_eq!(bytes(&read), [[1; 32], [2; 32]]);
    assert_eq!(read.next, None);
    // The count of unreadable contacts is one of the whole list, as of the last read.
    assert_eq!(read.unreadable, 3);
    assert_eq!(asked, [None, Some(1)]);
}

#[test]
fn a_read_adds_what_each_page_left_out() {
    let left_out = |count, next| Pages {
        left_out: count,
        ..page(&[], 1, next)
    };
    let (answer, asked) = walked(50, vec![Ok(left_out(2, Some(1))), Ok(left_out(3, None))]);
    let read = answer.expect("pages");
    // A page with no row is not the end of the list.
    assert_eq!(asked, [None, Some(1)]);
    assert_eq!((read.left_out, read.unreadable), (5, 1));
}

#[test]
fn a_page_that_fails_fails_the_read() {
    let (answer, _) = walked(
        5,
        vec![Ok(page(&[(1, "Ada")], 0, Some(1))), Err(ListFault::Store)],
    );
    assert_eq!(answer.err(), Some(ListFault::Store));
}

/// Runs `walk_from_start` on `script`, one answer per call, and counts the calls.
fn started(script: Script) -> (Result<Pages<u8>, ListFault>, usize) {
    let calls = RefCell::new(0);
    let pages = RefCell::new(script.into_iter());
    let answer = block_on(walk_from_start(0, async |_| {
        *calls.borrow_mut() += 1;
        pages.borrow_mut().next().expect("a page was scripted")
    }));
    (answer, calls.into_inner())
}

#[test]
fn a_list_that_changed_under_the_read_is_read_again_from_the_first_page() {
    let (answer, calls) = started(vec![
        Err(ListFault::Changed),
        Ok(page(&[(1, "Ada")], 0, None)),
    ]);
    assert_eq!(bytes(&answer.expect("the second read")), [[1; 32]]);
    assert_eq!(calls, 2);
}

#[test]
fn a_list_that_changes_on_every_read_is_read_four_times_and_given_up() {
    let script = (0..9).map(|_| Err(ListFault::Changed)).collect();
    let (answer, calls) = started(script);
    assert_eq!(answer.err(), Some(ListFault::Unclassified));
    // The first read, and three new starts.
    assert_eq!(calls, 4);
}

#[test]
fn a_fault_other_than_a_change_is_not_read_again() {
    let (answer, calls) = started(vec![Err(ListFault::Closed)]);
    assert_eq!(answer.err(), Some(ListFault::Closed));
    assert_eq!(calls, 1);
}

#[test]
fn a_page_is_as_big_as_the_rows_asked_for_within_the_bounds_of_the_library() {
    use pigeon_sdk::handle::{DEFAULT_CONTACT_LIST_PAGE_SIZE, MAX_CONTACT_LIST_PAGE_SIZE};
    assert_eq!(page_size(0).rows(), DEFAULT_CONTACT_LIST_PAGE_SIZE);
    assert_eq!(
        page_size(DEFAULT_CONTACT_LIST_PAGE_SIZE - 1).rows(),
        DEFAULT_CONTACT_LIST_PAGE_SIZE
    );
    assert_eq!(page_size(70).rows(), 70);
    assert_eq!(
        page_size(MAX_CONTACT_LIST_PAGE_SIZE + 400).rows(),
        MAX_CONTACT_LIST_PAGE_SIZE
    );
}
