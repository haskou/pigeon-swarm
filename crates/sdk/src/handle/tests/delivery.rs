// SPDX-License-Identifier: AGPL-3.0-only
//! What happens to an answer that the caller never reads (ADR 0028 section 2.9, "Caller cancels"):
//! the id of a receiver that was just opened names a receiver nobody can use, so it is closed. The
//! message half (a handed-out outcome is confirmed only once a caller has it) is tested where the
//! blobs open, in `messenger/receiver/tests/handout.rs`, and against a real node in
//! `crates/libp2p-client/tests/it/handle.rs`.

use std::fmt::{Debug, Display};

use serde::{Serialize, de::DeserializeOwned};

use super::{
    fixture::{Home, network, roles, start, within},
    net::Script,
};
use crate::{
    InboxOutcome,
    handle::{
        HandleError,
        delivery::{Handed, Returned, Ticket},
    },
    messenger::Handout,
    test_type_probes::implements,
};
use pigeon_core::payload::BlobSource;

#[tokio::test]
async fn a_receiver_id_that_the_caller_never_read_is_closed() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let (public, roles) = (network(b"public"), roles());
        let unread = handle.publish_inbox(&public, &roles);
        // The owner serves in order: when the second call is answered, the first one has opened
        // its receiver and sent the id.
        let second = within(handle.publish_inbox(&public, &roles)).await;
        assert!(
            matches!(second, Err(HandleError::ReceiverExists)),
            "{second:?}"
        );

        drop(unread);

        let again = within(handle.publish_inbox(&public, &roles)).await;
        assert!(
            again.is_ok(),
            "the receiver nobody could name was closed, so its network is free: {again:?}"
        );
    })
    .await;
}

#[test]
fn the_handed_answer_and_its_ticket_are_not_debug_display_or_serde() {
    assert!(!implements!(Handed: Debug));
    assert!(!implements!(Handed: Display));
    assert!(!implements!(Handed: Serialize));
    assert!(!implements!(Ticket: Debug));
    assert!(!implements!(Ticket: Serialize));
    assert!(!implements!(Returned: Debug));
    assert!(!implements!(Returned: Serialize));
    assert!(!implements!(Returned: DeserializeOwned));
}

#[test]
fn an_answer_that_read_nothing_gives_nothing_back() {
    assert!(Handed::nothing().returned().is_none());
}

#[tokio::test]
async fn an_answer_that_read_a_message_hands_over_the_outcome_and_the_ticket_of_its_receiver() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let id = within(handle.publish_inbox(&network(b"public"), &roles()))
            .await
            .unwrap();
        let named = || Handout::naming_a_blob_for_tests(BlobSource::Mailbox, [7; 32]);

        let (outcome, ticket) = Handed::of(InboxOutcome::Control, id, named()).into_parts();
        assert!(matches!(outcome, Some(InboxOutcome::Control)));
        let ticket = ticket.expect("a read message carries its ticket");
        assert_eq!(ticket.receiver, id);

        let (outcome, ticket) = Handed::nothing().into_parts();
        assert!(outcome.is_none() && ticket.is_none());

        let unread = Handed::of(InboxOutcome::Control, id, named()).returned();
        let Some(Returned::Unread(ticket, outcome)) = unread else {
            panic!("an unread message goes back to its receiver");
        };
        assert_eq!(ticket.into_inner().receiver, id);
        assert!(matches!(outcome.into_inner(), InboxOutcome::Control));
    })
    .await;
}
