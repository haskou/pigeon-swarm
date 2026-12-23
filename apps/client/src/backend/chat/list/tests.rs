// SPDX-License-Identifier: AGPL-3.0-only
//! The walk over the pages of the contact list: how far it reads, what it does
//! when the list changes, and how big a page it asks for. The pages here are
//! scripted: a page of the library names contacts and is made by the library
//! alone.

use std::cell::RefCell;

use super::{Pages, Place, RESTARTS, page_size, username_in, walk, walk_from_start};
use crate::port::chat::{ContactName, ListFault};
use crate::port::doubles::block_on;
use crate::port::doubles::chat::contact;

/// What a scripted source gives for the cursor it is asked at.
type Script = Vec<Result<Pages<u8>, ListFault>>;

fn page(names: &[(u8, &str)], unreadable: usize, next: Option<u8>) -> Pages<u8> {
    Pages {
        rows: names
            .iter()
            .map(|(byte, name)| contact(*byte, name))
            .collect(),
        unreadable,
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
fn a_list_that_keeps_changing_is_given_up_after_a_few_reads() {
    let script = (0..RESTARTS + 2).map(|_| Err(ListFault::Changed)).collect();
    let (answer, calls) = started(script);
    assert_eq!(answer.err(), Some(ListFault::Unclassified));
    assert_eq!(calls, RESTARTS);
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

/// Runs `username_in` on `script`, which answers one page per call in order;
/// the cursors the source was asked at come back with the answer.
fn username_read(
    script: Vec<Result<Place<u8>, ListFault>>,
) -> (Result<Option<ContactName>, ListFault>, Vec<Option<u8>>) {
    let asked = RefCell::new(Vec::new());
    let places = RefCell::new(script.into_iter());
    let answer = block_on(username_in(async |cursor| {
        asked.borrow_mut().push(cursor);
        places.borrow_mut().next().expect("a page was scripted")
    }));
    (answer, asked.into_inner())
}

/// The page that holds the contact, added by the username "ana".
fn here() -> Place<u8> {
    Place::Here(Some(ContactName::chosen("ana".to_owned())))
}

#[test]
fn the_username_of_a_contact_is_found_on_a_later_page() {
    let ana = Ok(Some(ContactName::chosen("ana".to_owned())));
    assert_eq!(username_read(vec![Ok(here())]), (ana.clone(), vec![None]));
    let later = vec![Ok(Place::Later(1)), Ok(Place::Later(2)), Ok(here())];
    assert_eq!(username_read(later), (ana, vec![None, Some(1), Some(2)]));
}

#[test]
fn a_contact_with_no_username_and_one_that_is_not_listed_have_none() {
    assert_eq!(
        username_read(vec![Ok(Place::Here(None))]),
        (Ok(None), vec![None])
    );
    let absent = vec![Ok(Place::Later(1)), Ok(Place::Nowhere)];
    assert_eq!(username_read(absent), (Ok(None), vec![None, Some(1)]));
}

#[test]
fn a_list_that_changes_under_the_username_is_read_again_from_its_start() {
    let script = vec![Ok(Place::Later(1)), Err(ListFault::Changed), Ok(here())];
    let (answer, asked) = username_read(script);
    assert_eq!(answer, Ok(Some(ContactName::chosen("ana".to_owned()))));
    assert_eq!(asked, [None, Some(1), None]);
}

#[test]
fn a_list_that_keeps_changing_or_cannot_be_read_is_not_a_contact_with_no_username() {
    let script = (0..=RESTARTS).map(|_| Err(ListFault::Changed)).collect();
    let (answer, asked) = username_read(script);
    assert_eq!(
        (answer, asked.len()),
        (Err(ListFault::Changed), RESTARTS + 1)
    );
    assert_eq!(
        username_read(vec![Err(ListFault::Store)]),
        (Err(ListFault::Store), vec![None])
    );
}
