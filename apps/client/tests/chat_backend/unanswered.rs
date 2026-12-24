// SPDX-License-Identifier: AGPL-3.0-only
//! A first message that nobody answered after its two rounds, on the real library
//! and a node of its own: the node took both copies and lost them, so the person
//! never saw one. The app says that nobody confirmed it, and "Try again" reaches
//! the person in a message request.
//!
//! The library waits 72 hours before a second round and as long before it gives up.
//! The first round and the second are run with the clock of the profile set back, so
//! the app finds both waits over at its next start, on the clock of today.

use std::error::Error;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime};

use pigeon_client::port::chat::{Delivery, MessageText, RequestsPort, TalkPort};
use pigeon_platform::clock::ManualClock;
use pigeon_sdk::{ContactListPageSize, NetworkId, NodeRoles};
use pigeon_test_support::files;

use super::node_process::NodeProcess;
use super::support::{add_by_card, block_on, card_of, environment, opened, wait_for_requests};
use super::{on_the_library, opened_again, own_states, sent_long_ago, settled, state_of};

/// A little more than the wait before the second round, and before the end of it.
const WAIT: Duration = Duration::from_mins(72 * 60 + 1);

/// What a node held at one moment.
struct Held(tempfile::TempDir);

/// Copies the folder `from`, with the rights of its files, to `to`, which is not
/// there yet.
fn copied(from: &Path, to: &Path) {
    let copied = Command::new("cp").arg("-a").arg(from).arg(to).status();
    assert!(copied.is_ok_and(|status| status.success()), "no copy");
}

/// Stops `node`, keeps what it holds, and starts it again.
fn kept(node: &mut NodeProcess) -> Held {
    let folder = tempfile::tempdir().unwrap_or_else(|error| panic!("no folder: {error}"));
    node.stop();
    copied(node.data_dir(), &folder.path().join("held"));
    node.restart();
    node.address();
    Held(folder)
}

/// Stops `node` and starts it again with what it held at `then`: what came since is
/// lost.
fn lose_what_came(node: &mut NodeProcess, then: &Held) {
    node.stop();
    let removed = files::remove_dir_all(node.data_dir());
    assert!(removed.is_ok(), "{removed:?}");
    copied(&then.0.path().join("held"), node.data_dir());
    node.restart();
    node.address();
}

/// Opens the account of the folder `dir`, closed until now, `ago` before now, and
/// sends what waits for its one contact again; how many copies went.
fn sent_again_long_ago(dir: &Path, node: &str, ago: Duration) -> Result<usize, Box<dyn Error>> {
    let then = SystemTime::now() - ago;
    let environment = environment().with_wall_clock(ManualClock::at(then).wall_clock());
    on_the_library(dir, node, &environment, async |handle, inbox| {
        let page = handle
            .contact_list(None, ContactListPageSize::default())
            .await?;
        let contact = page.rows().first().ok_or("no contact")?.account_id();
        let roles = NodeRoles::choose(&[node.to_owned()])?;
        let target = handle.target_of_contact(&contact, &roles).await?;
        let network = NetworkId::new(b"public".to_vec())?;
        let report = handle
            .resend_queued(inbox, &contact, &target, &network)
            .await?;
        Ok(report.sent())
    })
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_message_nobody_answered_twice_reaches_the_person_after_try_again() {
    let (mut server, node) = NodeProcess::busy_identities_and_mailboxes_on_a_fixed_port();
    let (dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    let bruno_key = add_by_card(&ada, &card_of(&bruno)).contact.account;
    drop(ada);
    drop(bruno);
    let before = kept(&mut server);

    // Two rounds, each taken by the node and lost before Bruno read it.
    let first = sent_long_ago(dir_a.path(), &node, 2 * WAIT, "hello, Bruno");
    assert!(first.is_ok(), "{first:?}");
    lose_what_came(&mut server, &before);
    let second = sent_again_long_ago(dir_a.path(), &node, WAIT);
    assert!(matches!(second, Ok(1)), "{second:?}");
    lose_what_came(&mut server, &before);

    // The app of today gives up on it, and says only that nobody confirmed it.
    let ada = opened_again(dir_a.path(), &node);
    let (lost, _) = own_states(&ada, bruno_key)
        .last()
        .copied()
        .unwrap_or_else(|| panic!("the message is not in the history"));
    assert_eq!(settled(&ada, bruno_key, lost).state, Delivery::NoAnswer);
    let bruno = opened_again(dir_b.path(), &node);
    let asked = block_on(bruno.chat.requests()).map(|list| list.rows.len());
    assert_eq!(asked, Ok(0), "Bruno got neither copy");

    // "Try again" sends the text of the message as a new one.
    let text = MessageText::new("hello, Bruno".to_owned());
    let again = block_on(ada.chat.send_again(bruno_key, text));
    let again = again.unwrap_or_else(|fault| panic!("it was not sent: {fault:?}"));
    assert_ne!(again.row, lost);
    assert_eq!(state_of(&again), Some(Delivery::Sent));
    let states = own_states(&ada, bruno_key);
    assert_eq!(
        states,
        [
            (lost, Some(Delivery::NoAnswer)),
            (again.row, Some(Delivery::Sent))
        ],
        "both stand in the chat"
    );
    let asked = wait_for_requests(&bruno, 1, Duration::from_secs(90));
    let texts = block_on(bruno.chat.request_texts(asked[0].key()));
    let texts = texts.unwrap_or_else(|fault| panic!("not read: {fault:?}"));
    let read: Vec<_> = texts.texts.iter().map(|one| one.text.as_text()).collect();
    assert_eq!(read, ["hello, Bruno"]);
}
