// SPDX-License-Identifier: AGPL-3.0-only
//! The look of a drain at the own mailbox (ADR 0021 section 2.6.2, "The inbox comes first"): it
//! opens, hands out and confirms nothing, it asks only the mailbox, and what it and a poll record
//! for the drains of the other networks is the last answered read.

use pigeon_core::{outbox::inbox_read::MailboxRead, payload::BlobSource};
use pigeon_proto::identity_records::NetworkId;

use super::doubles::{Fixture, Node, ScriptedOpens, Step, text_of};
use crate::profile::ReceiveError;

const BLOB: [u8; 40] = [5; 40];

const EMPTY: Option<MailboxRead> = Some(MailboxRead {
    full: false,
    all_handled: true,
});
const UNREAD: Option<MailboxRead> = Some(MailboxRead {
    full: false,
    all_handled: false,
});

/// Whether a drain in another network has an empty read of the mailbox of `fixture`.
fn is_proven_elsewhere(fixture: &Fixture) -> bool {
    let another = NetworkId::new(b"another".to_vec()).unwrap();
    let known = fixture.scene.profile.own_mailboxes(&another, None).unwrap();
    assert_eq!(
        known.recorded.len(),
        1,
        "the one own mailbox of the profile"
    );
    known.recorded.values().all(Option::is_some)
}

#[tokio::test]
async fn the_look_opens_hands_out_and_confirms_nothing() {
    let fixture = Fixture::new();
    let node = Node::default();
    node.put(BlobSource::Mailbox, BLOB.to_vec());
    let opens = ScriptedOpens::default();
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));

    for _ in 0..2 {
        let looked = receiver.look_at_own_mailboxes().await.unwrap();
        assert_eq!(looked.looked, UNREAD);
        assert!(looked.drains(receiver.mailbox.network().as_bytes()));
        assert_eq!(
            looked.recorded.into_values().collect::<Vec<_>>(),
            [None],
            "a mailbox with an unread blob gives no empty read"
        );
    }

    assert_eq!(opens.times_given(&BLOB), 0);
    assert_eq!(node.confirms(), []);
    assert_eq!(text_of(receiver.poll().await.unwrap()), BLOB);
    receiver.look_at_own_mailboxes().await.unwrap();
    assert_eq!(
        node.confirms(),
        [],
        "the outcome a poll gave is confirmed by the next poll, not by a look"
    );
}

#[tokio::test]
async fn a_blob_kept_for_a_local_cause_is_no_empty_read() {
    let fixture = Fixture::new();
    let node = Node::default();
    node.put(BlobSource::Mailbox, BLOB.to_vec());
    let opens = ScriptedOpens::default();
    opens.script(&BLOB, &[Step::Refuses(|| ReceiveError::Contended)]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    assert!(
        receiver.poll().await.unwrap().is_none(),
        "the poll gives nothing, and the blob stays at the node"
    );

    assert!(!is_proven_elsewhere(&fixture));
    let looked = receiver.look_at_own_mailboxes().await.unwrap();
    assert_eq!(looked.looked, UNREAD);
    assert!(receiver.poll().await.unwrap().is_some(), "it opens now");
    let looked = receiver.look_at_own_mailboxes().await.unwrap();
    assert_eq!(looked.looked, EMPTY);
}

#[tokio::test]
async fn a_failing_intro_queue_does_not_hold_the_copies() {
    let fixture = Fixture::new();
    let node = Node::default();
    node.fail_reads(BlobSource::IntroQueue, true);
    let mut receiver = fixture.receiver(&node);

    assert!(receiver.poll().await.unwrap().is_none());

    assert!(receiver.last_intro_error().is_some());
    assert!(is_proven_elsewhere(&fixture));
    let looked = receiver.look_at_own_mailboxes().await.unwrap();
    assert_eq!(looked.looked, EMPTY);
}

#[tokio::test]
async fn a_look_that_finds_a_new_blob_takes_the_proof_of_the_read_before_it_away() {
    let fixture = Fixture::new();
    let node = Node::default();
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
    assert!(!is_proven_elsewhere(&fixture), "a new open has no proof");
    receiver.look_at_own_mailboxes().await.unwrap();
    assert!(is_proven_elsewhere(&fixture));

    node.put(BlobSource::Mailbox, BLOB.to_vec());
    receiver.look_at_own_mailboxes().await.unwrap();

    assert!(!is_proven_elsewhere(&fixture));
}

#[tokio::test]
async fn a_round_that_takes_only_linking_events_proves_nothing() {
    let fixture = Fixture::new();
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);

    receiver.poll_linking().await.unwrap();

    assert!(!is_proven_elsewhere(&fixture));
}
