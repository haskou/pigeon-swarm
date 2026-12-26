// SPDX-License-Identifier: AGPL-3.0-only
//! The reads of the profile beside the commands (ADR 0028 section 2.9, "Reads beside every
//! command"): a node that says nothing holds up the command that asked it and no read.

use std::{
    future::{Future, poll_fn},
    pin::{Pin, pin},
    task::Poll,
    time::Duration,
};

use pigeon_crypto::{clock::timeout, mothers};
use pigeon_platform::timer::TokioTimer;

mod cost;
mod ending;
mod every_operation;
mod no_write;
mod order;
mod queues;
mod states;
mod turns;

use super::{
    contact_list::{added_as, home_with, of},
    fixture::{Home, start, until, within},
    net::Script,
    usernames::bob,
};
use crate::{
    ContactCard,
    handle::{ContactListPageSize, ConversationListPageSize, HistoryPageSize, PreviewLength},
    identifiers::AccountId,
    test_profile_net::address,
};

/// The longest a read may take, whatever a node does (ADR 0028 section 2.9, "The read bound").
const READ_BOUND: Duration = Duration::from_secs(5);

/// The answer of `read`, which waits for no node. The gate that holds the command beside it stays
/// closed until then.
async fn in_time<T>(read: impl Future<Output = T>) -> T {
    timeout(&TokioTimer, READ_BOUND, read)
        .await
        .expect("the read waited for the command that waits for a node")
}

/// Whether `call` has no answer yet, asked once.
async fn still_runs(call: &mut Pin<&mut (impl Future + ?Sized)>) -> bool {
    poll_fn(|context| Poll::Ready(call.as_mut().poll(context).is_pending())).await
}

/// A home that holds Bob as an accepted contact with the profile name Bob.
fn home_with_bob() -> Home {
    home_with(|profile| drop(added_as(profile, mothers::provisioning_b(), "Bob")))
}

/// The account of Bob.
fn bob_id() -> AccountId {
    of(&bob())
}

/// The card of Bob at the nodes 1 to 4.
fn card_of_four_nodes() -> ContactCard {
    let nodes: Vec<String> = (1..=4).map(address).collect();
    ContactCard::new(&bob_id(), &nodes).unwrap()
}

#[tokio::test]
async fn no_read_waits_for_a_confirm_whose_first_node_says_nothing() {
    within(async {
        let (home, script) = (home_with_bob(), Script::new());
        let handle = start(&home, &script).await;
        script.hold_directory();
        let mut confirm =
            pin!(handle.confirm_senders(&crate::NetworkId::public(), &card_of_four_nodes()));
        until(|| Script::count(&script.directory_connects) == 1).await;

        let contacts = in_time(handle.contact_list(None, ContactListPageSize::default())).await;
        let chats = in_time(handle.conversations(
            None,
            ConversationListPageSize::default(),
            PreviewLength::default(),
        ))
        .await;
        let trust = in_time(handle.contact_trust(&bob_id())).await;
        let profile = in_time(handle.contact_profile(&bob_id())).await;
        let history = in_time(handle.history_page(&bob_id(), None, HistoryPageSize::default()));
        let history = history.await;

        assert_eq!(contacts.unwrap().rows()[0].name(), "Bob");
        assert!(chats.unwrap().rows().is_empty());
        assert!(trust.is_ok());
        assert_eq!(profile.unwrap().unwrap().display_name(), "Bob");
        assert!(history.unwrap().messages().is_empty());
        assert!(
            still_runs(&mut confirm).await,
            "the confirm still waits for its first node"
        );
        assert_eq!(Script::count(&script.directory_connects), 1);
    })
    .await;
}
