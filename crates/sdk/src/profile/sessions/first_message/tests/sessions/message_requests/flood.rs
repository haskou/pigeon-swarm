// SPDX-License-Identifier: AGPL-3.0-only
//! The cap and the eviction: a flood of strangers leaves the cap of requests, the oldest gone with
//! everything the profile kept for them; an accepted contact is never a victim; a victim that
//! cannot be evicted is skipped.

use pigeon_store::{contacts::load_tombstone, correspondents};

use super::*;

/// Seconds between two arrivals.
const STEP: u64 = 10;

/// `count` strangers each send one first message to `bob`, one after the other.
fn flood(bob: &Bob, count: usize) -> Vec<Sender> {
    let strangers: Vec<Sender> = (0..count).map(stranger).collect();
    for (index, from) in strangers.iter().enumerate() {
        arrives(bob, from, index, STEP * (index as u64 + 1));
    }
    strangers
}

fn accept(bob: &Receiver, from: &Sender) {
    correspondents::add_for_a_test(&bob.profile.database, &from.account_id()).unwrap();
}

#[test]
fn seven_strangers_leave_four_requests_and_the_three_oldest_are_gone_whole() {
    let _cap = lower_request_cap(4);
    let bob = bob(8);

    let strangers = flood(&bob, 7);

    assert_eq!(request_count(&bob), 4);
    for gone in &strangers[..3] {
        assert!(!holds_request(&bob, gone));
        assert!(!holds_contact(&bob, gone));
        assert!(
            load_tombstone(&bob.profile.database, &gone.account_id())
                .unwrap()
                .is_none(),
            "an evicted request that removed no tombstone leaves none"
        );
        assert_eq!(session_bytes(&bob, gone), 0, "no session row");
        assert!(
            bob.profile
                .database
                .get(&list_name(gone))
                .unwrap()
                .is_none()
        );
    }
    for kept in &strangers[3..] {
        assert!(holds_request(&bob, kept));
        assert!(holds_contact(&bob, kept));
        assert!(session_bytes(&bob, kept) > 0);
        assert!(
            bob.profile
                .database
                .get(&list_name(kept))
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(
        seen_base_key_rows(&bob),
        4,
        "the evicted base keys went with them"
    );
}

#[test]
fn a_contact_that_was_accepted_survives_a_flood_that_evicts_every_request() {
    let _cap = lower_request_cap(2);
    let bob = bob(8);
    let first = stranger(0);
    arrives(&bob, &first, 0, STEP);
    accept(&bob, &first);
    assert_eq!(request_count(&bob), 0, "accepting leaves the count");
    let session_of_first = session_bytes(&bob, &first);

    for (index, from) in (1..7).map(stranger).enumerate() {
        arrives(&bob, &from, index + 1, STEP * (index as u64 + 2));
    }

    assert_eq!(request_count(&bob), 2);
    assert!(holds_contact(&bob, &first));
    assert!(
        !holds_request(&bob, &first),
        "an accepted contact has no head"
    );
    assert_eq!(session_bytes(&bob, &first), session_of_first);
}

#[test]
fn a_request_accepted_during_the_flood_leaves_the_count_and_makes_room() {
    let _cap = lower_request_cap(4);
    let bob = bob(8);
    let strangers = flood(&bob, 4);
    assert_eq!(request_count(&bob), 4);

    accept(&bob, &strangers[1]);
    assert_eq!(request_count(&bob), 3);
    let fifth = stranger(4);
    arrives(&bob, &fifth, 4, STEP * 5);

    assert_eq!(request_count(&bob), 4);
    for kept in [&strangers[0], &strangers[2], &strangers[3], &fifth] {
        assert!(holds_request(&bob, kept));
    }
    assert!(holds_contact(&bob, &strangers[1]));
    assert!(!holds_request(&bob, &strangers[1]));
}

#[test]
fn at_its_cap_the_entries_of_a_wiped_pair_leave_the_list_of_a_request() {
    let _cap = lower_request_cap(4);
    let bob = bob(0);
    let from = stranger(0);
    for second in 1..=3 {
        let message = bob.first_message_from(&from, 0, b"again");
        assert!(open_at(&bob, &message, STEP * second).is_ok());
    }
    let listed = |bob: &Receiver| {
        let stored = bob
            .profile
            .database
            .get(&list_name(&from))
            .unwrap()
            .unwrap();
        usize::from(stored[1])
    };
    assert_eq!(listed(&bob), 3);
    assert_eq!(wipe_the_held_pair(&bob), 3);
    let _keys = lower_base_key_cap(3);

    let message = bob.first_message_from(&from, 0, b"after the wipe");
    assert!(open_at(&bob, &message, STEP * 4).is_ok());

    assert_eq!(listed(&bob), 1, "only the live base key is listed");
}

#[test]
fn a_contact_stored_with_no_head_gets_one_at_its_next_first_message() {
    let bob = bob(2);
    let from = stranger(0);
    bob.profile
        .accept_contact_crypto(
            &from.account_id(),
            &from.device.doc_bytes,
            &from.device.list_bytes,
        )
        .unwrap();
    assert!(holds_contact(&bob, &from));
    assert!(!holds_request(&bob, &from));
    assert_eq!(
        request_count(&bob),
        0,
        "a contact with no head is not counted"
    );

    arrives(&bob, &from, 0, 77);

    let head = head_of(&bob, &from).expect("a head");
    assert_eq!(head.first_seen(), at(77));
    assert!(!head.tombstone_removed());
    assert_eq!(request_count(&bob), 1);
}

/// Damages the list of the request of `from`: it no longer reads back.
fn damage_the_list_of(bob: &Receiver, from: &Sender) {
    plant_row_in(&bob.profile, &list_name(from), &[1, 9]);
}

#[test]
fn a_victim_that_does_not_read_back_is_skipped_and_the_next_oldest_goes() {
    let _cap = lower_request_cap(2);
    let bob = bob(8);
    let strangers = flood(&bob, 2);
    damage_the_list_of(&bob, &strangers[0]);
    let third = stranger(2);

    arrives(&bob, &third, 2, STEP * 3);

    assert!(
        holds_request(&bob, &strangers[0]),
        "the damaged request is left alone"
    );
    assert!(!holds_request(&bob, &strangers[1]), "the next oldest went");
    assert!(holds_request(&bob, &third));
    assert_eq!(request_count(&bob), 2);
}

#[test]
fn with_no_victim_left_to_evict_the_new_message_is_refused_for_good_and_nothing_is_stored() {
    let _cap = lower_request_cap(1);
    let bob = bob(8);
    let strangers = flood(&bob, 1);
    damage_the_list_of(&bob, &strangers[0]);
    let before = every_row(&bob);
    let newcomer = stranger(1);
    let message = bob.first_message_from(&newcomer, 1, b"no room");

    let refused = open_at(&bob, &message, STEP * 2);

    assert!(
        matches!(refused, Err(ReceiveError::RequestCapFull)),
        "{refused:?}"
    );
    assert_eq!(every_row(&bob), before);
    assert!(!holds_contact(&bob, &newcomer));
}
