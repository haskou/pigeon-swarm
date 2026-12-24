// SPDX-License-Identifier: AGPL-3.0-only
//! A node that does not have the account, asked on the real library with two
//! real nodes, both of the test's own: one that has it, and one that has not.
//! The node of the run has little room left, so no test here makes an account on
//! it.

use std::time::{Duration, Instant};

use pigeon_client::backend::Backends;
use pigeon_client::port::account_at::{AccountAt, Elsewhere, OwnNodeSays};
use pigeon_client::port::chat::{ChatEvent, SessionPort};
use pigeon_client::port::first_run::{
    FirstRunBackend, NodeBackend, NodeEntry, UnlockAnswer, UnlockPolicy,
};
use pigeon_client::secret::SecretText;
use pigeon_platform::key_files::read_settings_file;

use super::node_process::{MAILBOX_FLAGS, NodeProcess};
use super::support::switch::Switch;
use super::support::{PASSWORD, block_on, block_on_for, opened, start, wait_for_message};
use super::{acquainted, made_on, node_kept, reached_beside_the_kept, unlocked_on, write};

/// The longest a word of a node takes that answers.
const TOLD_WITHIN: Duration = Duration::from_secs(60);

/// What the node of the session says about the account, once `backends` tells
/// it, and the node it is about.
fn word_of_the_node(backends: &Backends) -> (String, OwnNodeSays) {
    let deadline = Instant::now() + TOLD_WITHIN;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match block_on_for(backends.chat.next_event(), left) {
            Some(Some(ChatEvent::AccountAtOwnNode { node, says })) => {
                return (node.text().to_owned(), says);
            }
            Some(Some(_)) => {}
            Some(None) | None => panic!("the node of the session said nothing"),
        }
    }
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_node_without_the_account_is_not_saved_and_a_chat_on_the_first_node_goes_on() {
    let (_node, node) = NodeProcess::busy_identities_and_mailboxes();
    let (dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    assert_eq!(word_of_the_node(&ada), (node.clone(), OwnNodeSays::Held));
    let (ada_key, bruno_key) = acquainted(&ada, &bruno);
    let settings = || read_settings_file(dir_a.path()).expect("the settings file is read");
    let before = settings();

    // The second node is on this machine too, as the first one is: each is
    // reached because it is the typed one, and only one can be typed at a time.
    let other = NodeProcess::spawn_with(&MAILBOX_FLAGS);
    let switch = Switch::to(&other.address());
    let reached = reached_beside_the_kept(&ada, switch.address());
    assert_eq!(
        block_on(ada.chat.account_at(&reached)),
        AccountAt::NotHeld(Elsewhere::Serves)
    );
    assert_eq!(settings(), before, "the settings file was written");
    assert_eq!(node_kept(&ada).as_deref(), Some(&*node));

    // While that node is asked and says nothing, the chat on the first one goes
    // on in both directions.
    switch.silence();
    let mut asked = ada.chat.account_at(&reached);
    assert!(block_on_for(asked.as_mut(), Duration::from_secs(1)).is_none());
    write(&ada, bruno_key, "while a node is asked");
    wait_for_message(&bruno, ada_key, Duration::from_secs(20));
    write(&bruno, ada_key, "an answer");
    assert!(
        block_on_for(asked.as_mut(), Duration::ZERO).is_none(),
        "the node answered already, so this proves nothing"
    );
    wait_for_message(&ada, bruno_key, Duration::from_secs(20));
    assert_eq!(block_on(asked), AccountAt::NotChecked);
    assert_eq!(settings(), before, "the settings file was written");
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn an_account_that_its_own_node_does_not_have_is_told_so_and_no_other_node_is_refused() {
    // The account was published to a directory in memory: no real node has it.
    let own = NodeProcess::spawn_with(&MAILBOX_FLAGS);
    let node = own.address();
    let dir = made_on(&node);
    let backends = start(dir.path());
    unlocked_on(&backends, &node);
    let started = block_on(backends.chat.start());
    assert!(started.is_ok(), "{started:?}");
    assert_eq!(word_of_the_node(&backends), (node, OwnNodeSays::NotHeld));
    let other = NodeProcess::spawn_with(&MAILBOX_FLAGS);
    let reached = reached_beside_the_kept(&backends, &other.address());
    assert_eq!(
        block_on(backends.chat.account_at(&reached)),
        AccountAt::NotHeld(Elsewhere::NeitherHas)
    );
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn an_unlocked_account_asks_a_node_before_it_is_handed_over_and_a_close_ends_the_ask() {
    let (_node, node) = NodeProcess::busy_identities_and_mailboxes();
    let (_dir, backends, _) = opened(&node, "Ada Lovelace");
    block_on(backends.chat.lock());
    let _ = block_on(backends.first_run.profile_start());
    let password = SecretText::from_field(PASSWORD.to_owned());
    let unlocked = block_on(backends.first_run.unlock(password, UnlockPolicy::Checked));
    assert!(
        matches!(unlocked, Ok(UnlockAnswer::Opened(_))),
        "{unlocked:?}"
    );
    let reach = |typed: &str| {
        let typed = NodeEntry::typed(typed.to_owned());
        block_on(backends.first_run.reach_node(&typed, None)).expect("the node answers")
    };
    let other = NodeProcess::spawn_with(&MAILBOX_FLAGS);
    let switch = Switch::to(&other.address());
    for (address, answer) in [
        (&*node, AccountAt::Held),
        (switch.address(), AccountAt::NotHeld(Elsewhere::NoneKnown)),
    ] {
        let reached = reach(address);
        assert_eq!(block_on(backends.first_run.account_at(&reached)), answer);
    }
    // "Back" while the node says nothing: the account is closed at once.
    let reached = reach(switch.address());
    switch.silence();
    let mut asked = backends.first_run.account_at(&reached);
    assert!(block_on_for(asked.as_mut(), Duration::from_secs(1)).is_none());
    let closed = block_on_for(backends.first_run.close_unlocked(), Duration::from_secs(5));
    assert_eq!(closed, Some(()));
    assert_eq!(block_on(asked), AccountAt::NotChecked);
}
