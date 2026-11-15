// SPDX-License-Identifier: AGPL-3.0-only
//! The cursors of the receiver do not shift when the node drops blobs (an intro
//! queue expires after 30 days, and another reader's confirm deletes too). An
//! index that counted the blobs already looked at would point past an honest blob
//! the moment an older one disappeared.

use pigeon_core::payload::BlobSource;

use super::doubles::{Fixture, Node, ScriptedOpens, Step, text_of};
use crate::{error::TransportError, profile::ReceiveError};

#[tokio::test]
async fn an_expired_blob_does_not_shift_the_cursor() {
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        let fixture = Fixture::new();
        let node = Node::default();
        let (expiring, kept, opened, new) = (
            vec![1_u8; 30],
            vec![2_u8; 30],
            vec![3_u8; 30],
            vec![4_u8; 30],
        );
        for blob in [&expiring, &kept, &opened] {
            node.put(source, blob.clone());
        }
        // The first blob can never open and its confirm is lost, so it stays at
        // the node until it expires; the second is refused for a local cause
        // once and is kept; the third opens.
        let opens = ScriptedOpens::default();
        opens.script(&expiring, &[Step::Refuses(|| ReceiveError::NoActiveHolder)]);
        opens.script(&kept, &[Step::Refuses(|| ReceiveError::Contended)]);
        node.answer_next_confirm(Err(TransportError::TimedOut));
        let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

        let first = receiver.poll().await.unwrap();
        assert_eq!(text_of(first), opened);

        // The node drops the oldest blob and a new one arrives: every index
        // moves by one.
        node.drop_oldest(source);
        node.put(source, new.clone());

        let second = receiver.poll().await.unwrap();
        assert_eq!(
            text_of(second),
            kept,
            "the kept blob is opened, not skipped"
        );
        let third = receiver.poll().await.unwrap();
        assert_eq!(text_of(third), new, "the new blob is opened too");
    }
}
