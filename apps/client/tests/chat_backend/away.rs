// SPDX-License-Identifier: AGPL-3.0-only
//! An app that opens while its node is away, on the real library and node.

use std::time::{Duration, Instant};

use pigeon_client::port::chat::{
    ChatEvent, ContactsPort, Delivery, Direction, RequestList, RequestsPort, Route, SessionPort,
    StartFault, StoredPort,
};
use pigeon_client::port::first_run::FirstRunBackend as _;

use super::support::switch::Switch;
use super::support::{block_on, block_on_for, node_address, opened, start, wait_for_message};
use super::{acquainted, history, listed_name, sends, settled, unlocked_on};

/// The longest the stored chats take to show, whatever the node does. When the
/// library is asked first, a silent node holds them up until the dial ends: 9
/// seconds measured. That the library is not asked at all while the node is away
/// is held by the tests of the open on a paused clock.
const SHOWN_WITHIN: Duration = Duration::from_secs(5);

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn an_app_opened_while_its_node_is_away_shows_what_it_keeps_and_comes_back_by_itself() {
    let switch = Switch::to(&node_address());
    let (dir_a, ada, _) = opened(switch.address(), "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(switch.address(), "Bruno Diaz");
    let (ada_key, bruno_key) = acquainted(&ada, &bruno);
    switch.cut();
    let (row, state) = sends(&ada, bruno_key, "written offline");
    assert_eq!(state, Some(Delivery::Waiting));
    let kept = history(&ada, bruno_key);
    let mut chats = block_on(ada.chat.chats(None, 0)).expect("the chats");
    assert_eq!(chats.rows.len(), 1);
    // The card of a contact is held for one session: after a close the same
    // contact is written to through the introduction queue.
    assert_eq!(chats.rows[0].contact.route, Route::PeerCard);
    chats.rows[0].contact.route = Route::HeldOnly;
    drop(ada);

    // The node takes the connection and says nothing. The app opens, and while
    // the open waits for the node, everything stored can be read.
    switch.silence();
    let again = start(dir_a.path());
    let _ = block_on(again.first_run.profile_start());
    unlocked_on(&again, switch.address());
    let mut opening = again.chat.start();
    assert!(block_on_for(opening.as_mut(), Duration::from_secs(1)).is_none());
    let asked = Instant::now();
    let me = block_on(again.chat.own_person()).expect("the own person");
    assert_eq!(
        me.name.map(|name| name.text().to_owned()).as_deref(),
        Some("Ada Lovelace")
    );
    assert_eq!(
        listed_name(&again, bruno_key).as_deref(),
        Some("Bruno Diaz")
    );
    assert_eq!(block_on(again.chat.chats(None, 0)), Ok(chats));
    let requests = block_on(again.chat.requests());
    assert_eq!(requests, Ok(RequestList::default()));
    assert_eq!(history(&again, bruno_key), kept);
    let taken = asked.elapsed();
    assert!(taken < SHOWN_WITHIN, "the stored chats took {taken:?}");
    assert!(
        block_on_for(opening.as_mut(), Duration::ZERO).is_none(),
        "the node did not hold up the open, so this proves nothing"
    );

    // Now it refuses: the open says that the node is away.
    switch.cut();
    let answer = block_on(opening).map(|report| report.me.account);
    assert_eq!(answer, Err(StartFault::Unreachable));

    // The node is back, and nobody presses anything.
    switch.restore();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match block_on_for(again.chat.next_event(), left) {
            Some(Some(ChatEvent::Opened(answer))) => {
                assert_eq!(answer, Ok(()));
                break;
            }
            Some(Some(_)) => {}
            Some(None) | None => panic!("the account was not opened by itself"),
        }
    }
    wait_for_message(&bruno, ada_key, Duration::from_secs(90));
    // Nothing can be sent again once the contact confirmed it, so a second copy
    // would be there now.
    assert_eq!(settled(&again, bruno_key, row).state, Delivery::Sent);
    let received = (Direction::Received, "written offline".to_owned());
    let lines = history(&bruno, ada_key);
    assert_eq!(lines.iter().filter(|line| **line == received).count(), 1);
}
