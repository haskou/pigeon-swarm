// SPDX-License-Identifier: AGPL-3.0-only
//! The unsent texts with the real connector and a profile on a disk: a text is stored while a
//! command waits for a node that took the TCP connection and says nothing, and it is there after
//! the close and after the process was killed.

use std::{
    io::{BufRead as _, BufReader, Write as _},
    process::Stdio,
};

use pigeon_crypto::local_protection::MonotonicClock as _;
use pigeon_platform::monotonic::SuspendCountingClock;
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;
use pigeon_sdk::{
    ContactListPageSize, StoredUnsentText,
    error::{SdkError, UnsentRefused},
    handle::{HistoryMessage, HistoryPageSize},
};
use pigeon_test_support::child_test::child_test_command;

use super::{
    lock_bound::{SilentNode, closes_in_time},
    *,
};

/// How many stores of the largest text the measurement takes.
const STORES: usize = 9;

/// The variable that names the profile of [`the_process_that_is_killed`]. Unset in every ordinary
/// run, where that test returns at once.
const PROFILE_VARIABLE: &str = "PIGEON_UNSENT_KILL_PROFILE";

/// The full name of [`the_process_that_is_killed`] for `--exact`.
const CHILD_TEST: &str = "handle::unsent::the_process_that_is_killed";

/// What the child prints once the text is stored. Not at the start of its line: the harness of the
/// child prints the name of the test before it.
const STORED: &str = "UNSENT-TEXT-STORED";

/// The exit code of a child whose parent is gone.
const PARENT_GONE: i32 = 3;

fn text(text: &str) -> OutgoingText {
    OutgoingText::new(text.as_bytes().to_vec()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_stored_while_a_node_says_nothing_is_there_after_the_close() {
    let silent = SilentNode::listening().await;
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;
    let to = &bob.account.identity;
    alice
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &bob.card)
        .await
        .unwrap();
    let add = alice
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &silent.card_of(to));
    let _open = silent.dialled().await;

    let first = alice
        .handle
        .store_unsent(to, &network(), text("typed"), None);
    let first = first.await.unwrap().history_row();
    let edited = alice
        .handle
        .store_unsent(to, &network(), text("edited"), Some(first));
    let edited = edited.await.unwrap().history_row();
    drop(
        alice
            .handle
            .store_unsent(to, &network(), text("nobody waits"), None),
    );
    closes_in_time(&alice.handle, "add_contact, with a store").await;

    assert!(add.await.is_err(), "the add was still waiting");
    let again = alice.account.handle().await;
    let read = again.unsent_texts(to).await.unwrap();
    let texts: Vec<&[u8]> = read.texts().iter().map(StoredUnsentText::text).collect();
    assert_eq!(texts, [&b"edited"[..], b"nobody waits"]);
    assert_eq!(read.texts()[0].history_row(), edited);
    assert_eq!(read.unreadable(), 0);
    let found = again.accounts_with_unsent().await.unwrap();
    assert_eq!(found.accounts(), [*to]);
    again.close().await.unwrap();
}

/// The child of [`a_text_stored_before_a_kill_is_sent_once_by_hand`]: it stores a text for its one
/// contact while a confirm of that contact waits for a silent node, and then waits for its kill.
#[tokio::test(flavor = "multi_thread")]
async fn the_process_that_is_killed() {
    let Some(path) = std::env::var_os(PROFILE_VARIABLE) else {
        return;
    };
    let silent = SilentNode::listening().await;
    let handle = handle_at(path.into()).await;
    let contacts = handle.contact_list(None, ContactListPageSize::default());
    let to = contacts.await.unwrap().rows()[0].account_id();
    let _confirm = handle.confirm_senders(&pigeon_sdk::NetworkId::public(), &silent.card_of(&to));
    let _open = silent.dialled().await;
    let stored = handle.store_unsent(&to, &network(), text("typed before the kill"), None);
    let _ = stored.await.unwrap();

    println!("{STORED}");
    std::io::stdout().flush().unwrap();
    // The parent never writes: the read returns only when the parent is gone.
    let _ = std::io::stdin().lock().read_line(&mut String::new());
    std::process::exit(PARENT_GONE);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_stored_before_a_kill_is_sent_once_by_hand() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = roles_of(&address);
    let bob = Device::start(&address, &roles).await;
    let account = Account::published_at(&address).await;
    let handle = account.handle().await;
    handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &bob.card)
        .await
        .unwrap();
    handle.close().await.unwrap();

    let mut child = child_test_command(CHILD_TEST)
        .env(PROFILE_VARIABLE, &account.path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let stored = lines.any(|line| line.unwrap().contains(STORED));
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(stored, "the child stored the text before it ended");

    let handle = account.handle().await;
    let alice = Device::over(account, handle, &roles).await;
    let to = &bob.account.identity;
    let read = alice.handle.unsent_texts(to).await.unwrap();
    assert_eq!(read.unreadable(), 0);
    let [left] = read.texts() else {
        panic!("one text is not sent");
    };
    let row = left.history_row();
    let sent = alice.handle.send_unsent(alice.receiver, &bob.card, row);
    let sent = sent.await.unwrap();
    alice.send(&bob.card, b"the next one").await;

    assert!(sent.taken_for_every_device(), "{sent:?}");
    assert_eq!(sent.history_row(), Some(row));
    assert_eq!(bob.next_message().await, b"typed before the kill");
    assert_eq!(bob.next_message().await, b"the next one", "it came once");
    let again = alice.handle.send_unsent(alice.receiver, &bob.card, row);
    assert!(matches!(
        again.await,
        Err(HandleError::Sdk(SdkError::UnsentRefused(
            UnsentRefused::NotThere
        )))
    ));
    let page = alice
        .handle
        .history_page(to, None, HistoryPageSize::default());
    let page = page.await.unwrap();
    let texts: Vec<&[u8]> = page.messages().iter().map(HistoryMessage::text).collect();
    assert_eq!(texts, [&b"the next one"[..], b"typed before the kill"]);
    let left = alice.handle.unsent_texts(to).await.unwrap();
    assert!(left.texts().is_empty());
}

/// The time of one store of the largest text, alone and in the channel at a close.
#[ignore = "a measurement: run it alone, on a quiet machine, with TMPDIR on a disk"]
#[tokio::test(flavor = "multi_thread")]
async fn a_store_of_the_largest_text_is_inside_the_lock_bound() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;
    let to = &bob.account.identity;
    alice
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &bob.card)
        .await
        .unwrap();
    let largest = "x".repeat(MAX_TEXT_BYTES);
    let clock = SuspendCountingClock::process();

    let mut times = Vec::new();
    for _ in 0..STORES {
        let asked = clock.now();
        let stored = alice
            .handle
            .store_unsent(to, &network(), text(&largest), None);
        let _ = stored.await.unwrap();
        times.push(clock.now().saturating_sub(asked));
    }
    times.sort();
    println!(
        "one store alone: median {:?}, longest {:?}",
        times[STORES / 2],
        times[STORES - 1]
    );
    closes_in_time(&alice.handle, "nothing").await;

    let again = alice.account.handle().await;
    drop(again.store_unsent(to, &network(), text(&largest), None));
    closes_in_time(&again, "a store of the largest text").await;

    let last = alice.account.handle().await;
    let read = last.unsent_texts(to).await.unwrap();
    assert_eq!(read.texts().len(), STORES + 1);
    last.close().await.unwrap();
}
