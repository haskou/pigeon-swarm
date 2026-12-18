// SPDX-License-Identifier: AGPL-3.0-only
//! The class of a connection from the requests it carried (ADR 0036 rule 1).

use libp2p::swarm::ConnectionId;
use pigeon_proto::{
    mailbox_id::MailboxId,
    mailbox_v1::{ChallengeRequest, IntroQueueKey, Request, notify::NotifyKind},
};

use crate::notify::{ConnectionClasses, RequestClass};

fn connection(n: usize) -> ConnectionId {
    ConnectionId::new_unchecked(n)
}

#[test]
fn a_connection_that_carried_nothing_may_hold_either_protocol() {
    let classes = ConnectionClasses::default();
    assert!(classes.allows(connection(1), NotifyKind::Mailbox));
    assert!(classes.allows(connection(1), NotifyKind::Intro));
}

#[test]
fn an_own_connection_holds_the_mailbox_stream_and_not_the_intro_stream() {
    let mut classes = ConnectionClasses::default();
    classes.note(connection(1), RequestClass::Own);
    classes.note(connection(1), RequestClass::Own);
    assert!(classes.allows(connection(1), NotifyKind::Mailbox));
    assert!(!classes.allows(connection(1), NotifyKind::Intro));
}

#[test]
fn a_named_connection_holds_the_intro_stream_and_not_the_mailbox_stream() {
    let mut classes = ConnectionClasses::default();
    classes.note(connection(1), RequestClass::Named);
    assert!(classes.allows(connection(1), NotifyKind::Intro));
    assert!(!classes.allows(connection(1), NotifyKind::Mailbox));
}

#[test]
fn a_connection_that_carried_both_classes_holds_neither_protocol() {
    for (first, second) in [
        (RequestClass::Own, RequestClass::Named),
        (RequestClass::Named, RequestClass::Own),
    ] {
        let mut classes = ConnectionClasses::default();
        classes.note(connection(1), first);
        classes.note(connection(1), second);
        assert!(!classes.allows(connection(1), NotifyKind::Mailbox));
        assert!(!classes.allows(connection(1), NotifyKind::Intro));
    }
}

#[test]
fn the_class_belongs_to_one_connection_and_is_forgotten_with_it() {
    let mut classes = ConnectionClasses::default();
    classes.note(connection(1), RequestClass::Named);
    assert!(classes.allows(connection(2), NotifyKind::Mailbox));
    classes.forget(connection(1));
    assert!(classes.allows(connection(1), NotifyKind::Mailbox));
}

#[test]
fn the_challenges_are_classed_by_their_purpose() {
    let id = MailboxId::new([1; 32]);
    let queue = IntroQueueKey::new([2; 32]);
    let class = |challenge| RequestClass::of(&Request::Challenge(challenge));
    assert_eq!(class(ChallengeRequest::MailboxRead(id)), RequestClass::Own);
    assert_eq!(
        class(ChallengeRequest::IntroRead(queue)),
        RequestClass::Named
    );
    assert_eq!(
        class(ChallengeRequest::LinkingClose(queue)),
        RequestClass::Named
    );
}
