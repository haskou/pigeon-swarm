// SPDX-License-Identifier: AGPL-3.0-only
//! What a `Put` does to the notify stream of its mailbox (ADR 0036 rule 7): the
//! flag is set once a blob is stored, whether the client or a replica wrote it,
//! and for nothing else. The tests hold a stream place of the hub and read its
//! flag.

use super::{
    write::{Mailbox, replica},
    *,
};
use crate::{
    connection_gate::{SourceKeys, SourcePrefix},
    notify::{Admitted, NoticeKey},
};

const BLOB: &[u8] = b"an encrypted blob";

impl Node {
    /// The place of a notify stream for `mailbox`, as an accepted stream holds it.
    fn stream_of(&self, mailbox: &Mailbox) -> Admitted {
        self.notices
            .admit(
                NoticeKey::Mailbox(mailbox.owner.id()),
                SourceKeys::single_level(SourcePrefix::V4(1)),
            )
            .unwrap()
    }
}

#[test]
fn a_stored_put_sets_the_flag_of_the_stream_of_its_mailbox_only() {
    let node = Node::new(open(4));
    let (mailbox, other) = (node.mailbox(), node.mailbox());
    let (stream, bystander) = (node.stream_of(&mailbox), node.stream_of(&other));
    assert!(!stream.signal.take_pending());
    assert_eq!(
        node.put(&mailbox.put_at(BLOB, node.now_ms())),
        Response::Put
    );
    assert!(stream.signal.take_pending());
    assert!(!bystander.signal.take_pending());
}

#[test]
fn a_replica_write_that_stores_a_blob_sets_the_flag_too() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let stream = node.stream_of(&mailbox);
    let put = replica(&mailbox.put_at(BLOB, node.now_ms()));
    assert_eq!(node.put_from_peer(&put), Response::Put);
    assert!(stream.signal.take_pending());
}

#[test]
fn a_put_of_a_blob_the_node_holds_sets_no_flag() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let put = mailbox.put_at(BLOB, node.now_ms());
    assert_eq!(node.put(&put), Response::Put);
    let stream = node.stream_of(&mailbox);
    assert_eq!(node.put(&put), Response::Put);
    assert!(!stream.signal.take_pending());
}

#[test]
fn a_refused_put_sets_no_flag() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let stream = node.stream_of(&mailbox);
    let mut forged = mailbox.put_at(BLOB, node.now_ms());
    forged.proof.signature = [9; 64];
    assert_eq!(node.put(&forged), Response::Error(ErrorCode::Denied));
    assert!(!stream.signal.take_pending());
}

#[test]
fn a_put_to_a_mailbox_with_no_stream_is_answered_as_with_one() {
    let node = Node::new(open(4));
    let (watched, unwatched) = (node.mailbox(), node.mailbox());
    let _stream = node.stream_of(&watched);
    let (a, b) = (
        node.put(&watched.put_at(BLOB, node.now_ms())),
        node.put(&unwatched.put_at(BLOB, node.now_ms())),
    );
    assert_eq!(a, b);
}
