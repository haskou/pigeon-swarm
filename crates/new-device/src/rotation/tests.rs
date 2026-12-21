// SPDX-License-Identifier: AGPL-3.0-only
//! The nodes of the wait (ADR 0025 sections 2.8.5 and 9.10).

use super::NodeRotation;

fn nodes(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("/node/{index}")).collect()
}

#[test]
fn the_addresses_of_a_pass_are_the_nodes_in_the_order_given_without_repeats() {
    let mut given = nodes(3);
    given.push(given[0].clone());
    assert_eq!(NodeRotation::new(&given).addresses(), nodes(3).as_slice());
}

#[test]
fn no_nodes_give_no_addresses() {
    assert_eq!(NodeRotation::new(&[]).addresses(), &[] as &[String]);
}
