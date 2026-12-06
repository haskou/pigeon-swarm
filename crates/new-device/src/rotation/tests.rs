// SPDX-License-Identifier: AGPL-3.0-only
//! The order of the directory nodes of the wait (ADR 0025 section 2.8.5, R3:
//! a different node each time).

use super::NodeRotation;

fn nodes(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("/node/{index}")).collect()
}

/// The addresses the first fetch of each cycle would use, every fetch being
/// answered by the first node tried.
fn first_choices(rotation: &mut NodeRotation, cycles: usize) -> Vec<String> {
    (0..cycles)
        .map(|_| {
            let index = *rotation.cycle().first().expect("a node");
            rotation.answered_by(index);
            rotation.address(index).expect("address").to_owned()
        })
        .collect()
}

#[test]
fn two_fetches_in_a_row_never_use_the_same_node_when_there_are_two_or_more() {
    for count in 2..=5 {
        let mut rotation = NodeRotation::new(&nodes(count));
        let chosen = first_choices(&mut rotation, count * 3);
        assert!(
            chosen.windows(2).all(|pair| pair[0] != pair[1]),
            "{count} nodes: {chosen:?}"
        );
    }
}

#[test]
fn every_node_is_used_before_one_is_used_again() {
    let mut rotation = NodeRotation::new(&nodes(3));
    let chosen = first_choices(&mut rotation, 3);
    let mut sorted = chosen.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), 3, "{chosen:?}");
}

#[test]
fn a_single_node_is_used_every_time() {
    let mut rotation = NodeRotation::new(&nodes(1));
    let chosen = first_choices(&mut rotation, 3);
    assert_eq!(chosen, vec!["/node/0"; 3]);
}

#[test]
fn an_unreachable_node_is_followed_by_the_next_one_in_the_same_cycle() {
    let rotation = NodeRotation::new(&nodes(3));
    assert_eq!(rotation.cycle(), vec![0, 1, 2]);
    let mut moved = rotation.clone();
    moved.answered_by(1);
    assert_eq!(moved.cycle(), vec![2, 0, 1]);
}

#[test]
fn a_repeated_address_is_one_node() {
    let mut list = nodes(2);
    list.push(list[0].clone());
    let rotation = NodeRotation::new(&list);
    assert_eq!(rotation.cycle().len(), 2);
}

#[test]
fn no_nodes_give_an_empty_cycle() {
    let mut rotation = NodeRotation::new(&[]);
    assert_eq!(rotation.cycle(), Vec::<usize>::new());
    rotation.answered_by(0);
    assert_eq!(rotation.cycle(), Vec::<usize>::new());
}

#[test]
fn a_rotation_answered_by_its_last_node_is_back_at_its_start() {
    for count in 1..=5 {
        let fresh = NodeRotation::new(&nodes(count));
        let mut moved = fresh.clone();
        moved.answered_by(count - 1);
        assert_eq!(moved, fresh, "{count} nodes");
    }
}
