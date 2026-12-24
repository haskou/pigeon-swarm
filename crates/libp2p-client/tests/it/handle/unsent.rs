// SPDX-License-Identifier: AGPL-3.0-only
//! The unsent texts with the real connector and a profile on a disk: a text is stored while a
//! command waits for a node that took the TCP connection and says nothing, and it is there after
//! the close.

use pigeon_crypto::local_protection::MonotonicClock as _;
use pigeon_platform::monotonic::SuspendCountingClock;
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;
use pigeon_sdk::StoredUnsentText;

use super::{
    lock_bound::{SilentNode, closes_in_time},
    *,
};

/// How many stores of the largest text the measurement takes.
const STORES: usize = 9;

fn text(text: &str) -> OutgoingText {
    OutgoingText::new(text.as_bytes().to_vec()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_stored_while_a_node_says_nothing_is_there_after_the_close() {
    let silent = SilentNode::listening().await;
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;
    let to = &bob.account.identity;
    alice.handle.add_contact(&bob.card).await.unwrap();
    let add = alice.handle.add_contact(&silent.card_of(to));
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

/// The time of one store of the largest text, alone and in the channel at a close.
#[ignore = "a measurement: run it alone, on a quiet machine, with TMPDIR on a disk"]
#[tokio::test(flavor = "multi_thread")]
async fn a_store_of_the_largest_text_is_inside_the_lock_bound() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;
    let to = &bob.account.identity;
    alice.handle.add_contact(&bob.card).await.unwrap();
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
