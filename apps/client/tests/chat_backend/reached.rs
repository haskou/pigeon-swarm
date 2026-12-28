// SPDX-License-Identifier: AGPL-3.0-only
//! How a contact is reached and named with no card at hand, on the real library
//! and a node of the test's own: after an accept, after a restart, and while it
//! has not answered yet. A contact on another node is not here: the client never
//! dials a loopback address that a card names, so the library holds that proof
//! (`send::kept_nodes` of `pigeon-libp2p-client`).

use std::time::{Duration, Instant};

use pigeon_client::backend::Backends;
use pigeon_client::port::chat::{Accepted, AccountKey, Delivery, Direction, RequestsPort as _};

use super::node_process::NodeProcess;
use super::support::switch::Switch;
use super::support::{add_by_card, block_on, card_of, opened, wait_for_requests};
use super::{
    REQUEST_WAIT, add_by_name, history, listed_name, opened_again, own_states, sends, write_by_name,
};

/// How long the fetch of a profile may take on the node of a test.
const NAMED_WAIT: Duration = Duration::from_secs(60);

/// An accept that moved `texts` messages into the chat and lost nothing.
fn moved(texts: usize) -> Accepted {
    Accepted {
        texts,
        ..Accepted::default()
    }
}

/// Waits until `backends` lists `account` by the name `name`; every other name
/// it was listed by until then, each once.
pub(super) fn names_until(backends: &Backends, account: AccountKey, name: &str) -> Vec<String> {
    let deadline = Instant::now() + NAMED_WAIT;
    let mut before = Vec::new();
    loop {
        let shown = listed_name(backends, account);
        match shown {
            Some(shown) if shown == name => return before,
            Some(shown) if before.last() != Some(&shown) => before.push(shown),
            _ => {}
        }
        assert!(Instant::now() < deadline, "listed as {before:?} for good");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn an_accepted_person_is_listed_by_the_name_they_chose_with_no_restart_and_no_press() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (_dir_a, ada, ada_name) = opened(&address, "Ada Lovelace");
    let (_dir_h, hugo, _) = opened(&address, "Hugo Best");
    write_by_name(&hugo, &ada_name, "hello");
    let request = wait_for_requests(&ada, 1, REQUEST_WAIT).remove(0);

    let accepted = block_on(ada.chat.accept_request(request.key()));
    assert_eq!(accepted, Ok(moved(1)));

    // Until the profile was read the row shows the number of the request.
    let before = names_until(&ada, request.account, "Hugo Best");
    assert!(
        before.iter().all(|name| name == request.number.text()),
        "{before:?}"
    );
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_contact_added_by_card_gets_a_text_after_a_restart() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    // Ada knows the node by another address than the card names.
    let switch = Switch::to(&address);
    let (dir_a, ada, _) = opened(switch.address(), "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&address, "Bruno Diaz");
    let bruno_key = add_by_card(&ada, &card_of(&bruno)).contact.account;
    drop(ada);

    let again = opened_again(dir_a.path(), switch.address());
    assert_eq!(
        listed_name(&again, bruno_key).as_deref(),
        Some("Bruno Diaz")
    );
    let (_, state) = sends(&again, bruno_key, "after a restart");
    assert_eq!(state, Some(Delivery::Sent));
    let request = wait_for_requests(&bruno, 1, REQUEST_WAIT).remove(0);
    let accepted = block_on(bruno.chat.accept_request(request.key()));
    assert_eq!(accepted, Ok(moved(1)));
    assert_eq!(
        history(&bruno, request.account),
        [(Direction::Received, "after a restart".to_owned())]
    );
}

/// How long the texts that wait may take to arrive once the contact answered:
/// the library waits up to a minute before its third try of a copy.
const ARRIVED_WAIT: Duration = Duration::from_secs(90);

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn eight_texts_to_a_person_who_has_not_answered_wait_and_all_arrive_in_order_after_the_answer() {
    // A node with its own limits takes five first messages at once for one device.
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (_dir_a, ada, _) = opened(&address, "Ada Lovelace");
    let (_dir_b, bruno, bruno_name) = opened(&address, "Bruno Diaz");
    let bruno_key = add_by_name(&ada, &bruno_name);
    let texts: Vec<String> = (1..=8).map(|number| format!("text {number}")).collect();
    let sent: Vec<Option<Delivery>> = texts
        .iter()
        .map(|text| sends(&ada, bruno_key, text).1)
        .collect();
    let taken = |state: &Option<Delivery>| *state == Some(Delivery::Sent);
    let waits = |state: &Option<Delivery>| *state == Some(Delivery::Waiting);
    assert!(
        sent.iter().all(|state| taken(state) || waits(state)),
        "{sent:?}"
    );
    assert!(sent.iter().any(waits), "the node took them all: {sent:?}");

    // Bruno answers by accepting; Ada presses nothing.
    let request = wait_for_requests(&bruno, 1, REQUEST_WAIT).remove(0);
    // How many texts reached the request by now is up to the node.
    match block_on(bruno.chat.accept_request(request.key())) {
        Ok(accepted) if accepted.texts > 0 => assert_eq!(accepted, moved(accepted.texts)),
        other => panic!("{other:?}"),
    }
    let deadline = Instant::now() + ARRIVED_WAIT;
    loop {
        let states = own_states(&ada, bruno_key);
        assert_eq!(states.len(), texts.len());
        for (_, state) in &states {
            assert!(
                !matches!(
                    state,
                    Some(Delivery::NotDelivered | Delivery::Unconfirmed(_))
                ),
                "{states:?}"
            );
        }
        if history(&bruno, request.account).len() == texts.len() {
            break;
        }
        assert!(Instant::now() < deadline, "not all arrived: {states:?}");
        std::thread::sleep(Duration::from_millis(500));
    }
    let received: Vec<_> = texts
        .into_iter()
        .map(|text| (Direction::Received, text))
        .collect();
    assert_eq!(history(&bruno, request.account), received);
}
