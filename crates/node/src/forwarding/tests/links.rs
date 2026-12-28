// SPDX-License-Identifier: AGPL-3.0-only
//! Which connections are links.

use std::collections::HashSet;

use pigeon_net::forwarding::PathNetwork::{Private, Public};

use super::{super::Links, connection, peer};

/// The numbers of the first `count` connections that are links.
fn held(links: &Links, count: usize) -> Vec<usize> {
    let numbers = 0..count;
    numbers
        .filter(|number| links.holds(connection(*number)))
        .collect()
}

#[test]
fn a_target_is_reached_on_its_oldest_link() {
    let mut links = Links::new(Public, HashSet::new());
    for (number, target) in [(0, 1), (1, 2), (2, 1)] {
        links.add(connection(number), peer(target));
    }
    assert_eq!(links.to(&peer(1)), Some(connection(0)));
    assert_eq!(links.to(&peer(2)), Some(connection(1)));
    assert_eq!(links.to(&peer(3)), None);

    links.remove(connection(0));
    assert_eq!(links.to(&peer(1)), Some(connection(2)));
    assert!(!links.holds(connection(0)));
    links.remove(connection(2));
    assert_eq!(links.to(&peer(1)), None);
}

#[test]
fn a_private_network_has_eight_links_and_the_listed_peers_come_first() {
    let mut links = Links::new(Private, HashSet::from([peer(9), peer(10)]));
    for number in 0..9_u16 {
        links.add(connection(number.into()), peer(number));
    }
    assert_eq!(held(&links, 9), [0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(links.to(&peer(8)), None, "a connection without a place");

    links.add(connection(9), peer(9));
    links.add(connection(10), peer(10));
    assert_eq!(held(&links, 11), [0, 1, 2, 3, 4, 5, 9, 10]);
    assert_eq!(links.to(&peer(9)), Some(connection(9)));

    links.remove(connection(0));
    assert_eq!(held(&links, 11), [1, 2, 3, 4, 5, 6, 9, 10]);
}

/// The cap on reservations bounds the links of the public network.
#[test]
fn each_reservation_of_the_public_network_is_a_link() {
    let mut links = Links::new(Public, HashSet::new());
    for number in 0..20_u16 {
        links.add(connection(number.into()), peer(number));
    }
    assert_eq!(held(&links, 30).len(), 20);
    assert_eq!(links.to(&peer(12)), Some(connection(12)));
}
