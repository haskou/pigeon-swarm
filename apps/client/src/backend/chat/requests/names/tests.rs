// SPDX-License-Identifier: AGPL-3.0-only
//! The names behind the keys, with numbers for names: what a deletion of many
//! hands to the library after the list changed under its question.

use super::{RequestNames, Unlisted};
use crate::port::chat::{RequestKey, RequestSet, UnreadableKey};
use crate::port::doubles::chat::key;

/// The request of the account of `byte`, first seen at `first_seen_ms`.
fn row(byte: u8, first_seen_ms: u64) -> RequestKey {
    RequestKey {
        account: key(byte),
        first_seen_ms,
    }
}

#[test]
fn a_row_that_left_the_list_has_no_name_and_a_newer_one_is_not_taken_for_it() {
    let mut names = RequestNames::default();
    let asked = RequestSet::Listed(vec![row(1, 100), row(2, 200), row(3, 300)]);
    names.keep(
        [(row(1, 100), 1), (row(2, 200), 2), (row(3, 300), 3)],
        vec![],
    );
    // The first stays, the second was evicted, a newer one of the third account
    // came, and so did one of a fourth.
    names.keep(
        [(row(4, 500), 40), (row(3, 400), 30), (row(1, 100), 10)],
        vec![],
    );
    let taken = names.take(&asked);
    assert_eq!(taken, (RequestSet::Listed(vec![row(1, 100)]), vec![10]));
    // The control: those that came later are asked for by their own keys.
    let later = RequestSet::Listed(vec![row(3, 400), row(4, 500)]);
    assert_eq!(names.take(&later), (later, vec![30, 40]));
}

#[test]
fn what_cannot_be_read_keeps_its_name_while_the_page_holds_its_key() {
    let mut names = RequestNames::default();
    let question = RequestSet::Unreadable(names.keep([], vec![1, 2]));
    // Lists are read while the question is open, each with keys of its own.
    let mut page = names.keep([(row(1, 100), 9)], vec![11, 12, 13]);
    for _ in 0..3 {
        page = names.keep([(row(1, 100), 9)], vec![11, 12, 13]);
    }
    // The two of the question, the last list and the one the page had before it,
    // however many were read.
    assert_eq!(names.unreadable.len(), 2 + 3 + 3);
    assert_eq!(names.take(&question), (question.clone(), vec![1, 2]));
    // The question is gone and the page has another list: nothing old is kept.
    drop(question);
    drop(page);
    let page = names.keep([], vec![21]);
    assert_eq!(names.unreadable.len(), 1);
    assert_eq!(names.take(&RequestSet::Unreadable(page)).1, [21]);
}

#[test]
fn no_deletion_of_one_set_takes_a_name_of_the_other() {
    let mut names = RequestNames::default();
    let deletable = names.keep([(row(1, 100), 1)], vec![2]);
    let strange = RequestSet::Unreadable(vec![UnreadableKey::unique()]);
    assert_eq!(names.take(&strange).1, [0; 0]);
    assert_eq!(names.take(&RequestSet::Unreadable(deletable)).1, [2]);
    assert_eq!(names.take(&RequestSet::Listed(vec![row(1, 100)])).1, [1]);
}

#[test]
fn a_deletion_that_removed_nothing_can_be_tried_again_with_the_same_names() {
    let mut names = RequestNames::default();
    let deletable = names.keep([(row(1, 100), 1), (row(2, 200), 2)], vec![3]);
    for asked in [
        RequestSet::Listed(vec![row(2, 200)]),
        RequestSet::Unreadable(deletable),
    ] {
        let taken = names.take(&asked);
        let first = taken.1.clone();
        assert_eq!(first.len(), 1);
        assert_eq!(names.take(&asked).1, [0; 0]);
        names.put_back(taken);
        assert_eq!(names.take(&asked).1, first);
    }
}

#[test]
fn a_list_of_pages_names_each_request_with_no_row_once() {
    let mut names = Unlisted::default();
    // A read that the list changed under, and then the one that ended.
    names.add(true, vec![90], vec![91]);
    names.add(true, vec![1], vec![7, 8]);
    names.add(false, vec![], vec![7, 8]);
    names.add(false, vec![2, 3], vec![7, 8]);
    assert_eq!(names.into_names(), [1, 2, 3, 7, 8]);
}
