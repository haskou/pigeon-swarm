// SPDX-License-Identifier: AGPL-3.0-only
//! The list of the saved nodes: what is checked, once, and what each answer
//! changes.

use super::{Check, ListNote, NodeList};
use crate::port::saved_nodes::NodeAnswer;
use crate::port::saved_nodes::doubles::saved_node;

/// No place.
const NONE: [usize; 0] = [];

const FIRST: &str = "mynode.example.org:2049";
const SECOND: &str = "node-b.example.net:2049";
const THIRD: &str = "192.0.2.20:4001";

fn list(names: &[&str]) -> NodeList {
    NodeList::of(names.iter().map(|name| saved_node(name)).collect())
}

fn checks(list: &NodeList) -> Vec<Check> {
    list.rows().iter().map(|row| row.check).collect()
}

#[test]
fn the_nodes_are_listed_in_the_order_of_the_file_and_none_was_heard_of() {
    let list = list(&[FIRST, SECOND, THIRD]);

    let names: Vec<_> = list
        .rows()
        .iter()
        .map(|row| row.node.name_and_port())
        .collect();

    assert_eq!(names, [FIRST, SECOND, THIRD]);
    assert_eq!(checks(&list), [Check::Checking; 3]);
}

#[test]
fn no_more_than_four_nodes_are_listed_or_checked() {
    let mut list = list(&["a:1", "b:2", "c:3", "d:4", "e:5"]);

    assert_eq!(list.rows().len(), 4);
    assert_eq!(list.begin(), [0, 1, 2, 3]);
}

#[test]
fn settings_with_no_node_give_an_empty_list_with_nothing_to_check() {
    let mut list = list(&[]);

    assert_eq!(list.rows(), []);
    assert!(!list.checking());
    assert_eq!(list.note(), None);
    assert_eq!(list.begin(), NONE);
}

#[test]
fn the_nodes_are_given_to_check_once() {
    let mut list = list(&[FIRST, SECOND]);

    assert_eq!(list.begin(), [0, 1]);
    assert_eq!(list.begin(), NONE);

    list.answered(0, NodeAnswer::Up);
    list.answered(1, NodeAnswer::Down);
    assert!(list.begin().is_empty(), "also after every answer came");
}

#[test]
fn an_answer_changes_its_own_row_only() {
    let mut list = list(&[FIRST, SECOND, THIRD]);

    list.answered(1, NodeAnswer::WrongId);

    assert_eq!(
        checks(&list),
        [
            Check::Checking,
            Check::Answered(NodeAnswer::WrongId),
            Check::Checking
        ]
    );
    assert!(list.checking());
}

#[test]
fn a_second_answer_and_an_answer_for_no_row_change_nothing() {
    let mut list = list(&[FIRST]);
    list.answered(0, NodeAnswer::WrongId);
    let before = list.clone();

    list.answered(0, NodeAnswer::Up);
    list.answered(1, NodeAnswer::Up);

    assert_eq!(list, before);
    assert!(!list.checking());
}

#[test]
fn the_note_is_for_every_node_down_or_for_any_other_id_and_comes_with_the_first_of_those() {
    let (up, down, wrong) = (NodeAnswer::Up, NodeAnswer::Down, NodeAnswer::WrongId);
    let another = Some(ListNote::AnotherId);
    for (first, before, last, after) in [
        (down, None, down, Some(ListNote::AllDown)),
        (down, None, up, None),
        (up, None, up, None),
        (down, None, wrong, another),
        (up, None, wrong, another),
        (wrong, another, up, another),
        (wrong, another, down, another),
    ] {
        let mut list = list(&[FIRST, SECOND]);
        list.answered(0, first);
        assert_eq!(list.note(), before, "{first:?}, one is checking");

        list.answered(1, last);
        assert_eq!(list.note(), after, "{first:?} and {last:?}");
    }
}

#[test]
fn an_ended_list_shows_nothing_checks_nothing_and_takes_no_answer() {
    let mut checked = list(&[FIRST, SECOND]);
    assert_eq!(checked.begin(), [0, 1]);
    let not_checked = list(&[FIRST, SECOND]);

    for mut ended in [checked, not_checked] {
        ended.end();
        ended.answered(0, NodeAnswer::WrongId);

        assert_eq!(ended.rows(), []);
        assert_eq!(ended.note(), None);
        assert_eq!(ended.begin(), [0_usize; 0]);
    }
}
