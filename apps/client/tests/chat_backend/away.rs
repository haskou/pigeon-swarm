// SPDX-License-Identifier: AGPL-3.0-only
//! An app that opens while its node is away, on the real library and node.

use std::time::{Duration, Instant};

use pigeon_client::port::chat::{
    ChatEvent, ContactsPort, Delivery, Direction, LinkState, MessageText, RequestList,
    RequestsPort, SendFault, SessionPort, StartFault, StoredPort, TalkPort,
};
use pigeon_client::port::first_run::FirstRunBackend as _;

use super::node_process::NodeProcess;
use super::support::switch::Switch;
use super::support::{
    Running, add_by_card, block_on, block_on_for, card_of, node_address, opened, start,
    wait_for_message,
};
use super::{acquainted, history, listed_name, own_states, sends, settled, unlocked_on, write_to};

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
    let chats = block_on(ada.chat.chats(None, 0)).expect("the chats");
    assert_eq!(chats.rows.len(), 1);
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
    until_it_opens_by_itself(&again);
    wait_for_message(&bruno, ada_key, Duration::from_secs(90));
    // Nothing can be sent again once the contact confirmed it, so a second copy
    // would be there now.
    assert_eq!(settled(&again, bruno_key, row).state, Delivery::Sent);
    let received = (Direction::Received, "written offline".to_owned());
    let lines = history(&bruno, ada_key);
    assert_eq!(lines.iter().filter(|line| **line == received).count(), 1);
}

/// Waits until the account of `app` was opened by the runtime itself.
fn until_it_opens_by_itself(app: &Running) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match block_on_for(app.chat.next_event(), left) {
            Some(Some(ChatEvent::Opened(answer))) => {
                assert_eq!(answer, Ok(()));
                return;
            }
            Some(Some(_)) => {}
            Some(None) | None => panic!("the account was not opened by itself"),
        }
    }
}

/// The app on the profile in `dir`, opened while its node at `node` does not answer,
/// with its stored contacts read as the page of the app reads them.
fn opened_away(dir: &std::path::Path, node: &str) -> Running {
    let app = start(dir);
    let _ = block_on(app.first_run.profile_start());
    unlocked_on(&app, node);
    let answer = block_on(app.chat.start()).map(|report| report.me.account);
    assert_eq!(answer, Err(StartFault::Unreachable));
    assert!(block_on(app.chat.contacts(None, 0)).is_ok());
    app
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn texts_written_while_the_node_is_away_since_the_start_wait_and_go_out_first_and_once() {
    let switch = Switch::to(&node_address());
    let (dir_a, ada, _) = opened(switch.address(), "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(switch.address(), "Bruno Diaz");
    let (ada_key, bruno_key) = acquainted(&ada, &bruno);
    let before = history(&bruno, ada_key);
    drop(ada);
    switch.cut();

    // The app has no inbox: each text is a message that waits, under the key it was
    // stored with.
    let ada = opened_away(dir_a.path(), switch.address());
    let texts = ["written first", "written second", "written third"];
    let kept = [texts[0], texts[1]].map(|text| {
        let (row, state) = sends(&ada, bruno_key, text);
        assert_eq!(state, Some(Delivery::Waiting), "{text}");
        row
    });
    let waiting = kept.map(|row| (row, Some(Delivery::Waiting)));
    let shows = |app: &Running| {
        assert!(own_states(app, bruno_key).ends_with(&waiting));
        let page = block_on(app.chat.page(bruno_key, None)).expect("the page");
        let unsent = page.unsent.expect("the newest page says what was not sent");
        assert_eq!((unsent.texts, unsent.unreadable), (vec![], 0));
        history(app, bruno_key)
    };
    let lines = shows(&ada);

    // A message of the history is not kept a second time.
    let again = MessageText::new(texts[0].to_owned());
    let again = block_on(ada.chat.send_again(bruno_key, again)).map(|sent| sent.row);
    assert_eq!(again, Err(SendFault::Unreachable));
    assert_eq!(shows(&ada), lines);

    // The app is closed and opened, and the node is still away.
    drop(ada);
    let ada = opened_away(dir_a.path(), switch.address());
    assert_eq!(shows(&ada), lines);

    // The node is back. Nobody presses anything for the two texts, and a third one
    // is written.
    switch.restore();
    until_it_opens_by_itself(&ada);
    let (last, _) = sends(&ada, bruno_key, texts[2]);
    for row in [kept[0], kept[1], last] {
        assert_eq!(settled(&ada, bruno_key, row).state, Delivery::Sent);
    }
    let mut expected = before;
    expected.extend(texts.map(|text| (Direction::Received, text.to_owned())));
    assert_eq!(history(&bruno, ada_key), expected);
}

/// Passes over the events of `app` until the link is told as `state`, for `wait`
/// at most: after how long it was told.
fn link_within(app: &Running, state: LinkState, wait: Duration) -> Option<Duration> {
    let from = Instant::now();
    loop {
        let left = wait.saturating_sub(from.elapsed());
        match block_on_for(app.chat.next_event(), left) {
            Some(Some(ChatEvent::Link(told))) if told == state => return Some(from.elapsed()),
            Some(Some(_)) => {}
            Some(None) => panic!("the runtime ended"),
            None => return None,
        }
    }
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_node_that_takes_the_connection_and_answers_nothing_is_told_in_less_than_70_seconds() {
    let switch = Switch::to(&node_address());
    let (_dir, ada, _) = opened(switch.address(), "Ada Lovelace");
    // What follows the open is over, and the node works.
    let rest = Duration::from_secs(5);
    assert_eq!(link_within(&ada, LinkState::Unreachable, rest), None);
    switch.silence();
    let limit = Duration::from_secs(70);
    let told = link_within(&ada, LinkState::Unreachable, limit);
    assert!(told.is_some(), "not told in {limit:?}");
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn after_an_outage_an_app_on_a_slow_line_is_connected_again_and_receives_in_less_than_a_minute() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let switch = Switch::to(&address);
    let (_dir_a, ada, _) = opened(switch.address(), "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&address, "Bruno Diaz");
    // No text before the outage. One would leave a confirmation that is sent for
    // half a minute, and each try of it reads the inbox beside the loop.
    let ada_key = add_by_card(&bruno, &card_of(&ada)).contact.account;
    let bruno_key = add_by_card(&ada, &card_of(&bruno)).contact.account;
    let cut = Instant::now();
    switch.cut();
    let outage = Duration::from_secs(45);
    assert!(link_within(&ada, LinkState::Unreachable, outage).is_some());
    std::thread::sleep(outage.saturating_sub(cut.elapsed()));
    let refused = switch.refused();
    assert!(
        (1..45).contains(&refused),
        "{refused} connections in {outage:?}"
    );

    // Nobody presses anything in this app from here on.
    switch.slow_down(Duration::from_millis(1200));
    switch.restore();
    let back = Instant::now();
    write_to(&bruno, ada_key, "after the outage");
    let limit = Duration::from_secs(60);
    let (mut connected, mut received) = (None, None);
    while connected.is_none() || received.is_none() {
        let left = limit.saturating_sub(back.elapsed());
        match block_on_for(ada.chat.next_event(), left) {
            Some(Some(ChatEvent::Link(LinkState::Connected))) => connected = Some(back.elapsed()),
            Some(Some(ChatEvent::Received { from })) if from == bruno_key => {
                received = Some(back.elapsed());
            }
            Some(Some(_)) => {}
            Some(None) => panic!("the runtime ended"),
            None => panic!("connected after {connected:?}, received after {received:?}"),
        }
    }
}
