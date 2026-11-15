// SPDX-License-Identifier: AGPL-3.0-only
//! The first page of an answer is not a limit: 64 blobs that never open are
//! confirmed and deleted in the round they are read, so the blob behind them,
//! an honest message, is on the next page of the next poll (ADR 0021 section 4,
//! "A grantee that spams"; the node ends an answer at 64 blobs).

use pigeon_core::payload::BlobSource;
use pigeon_proto::mailbox_v1::limits::MAX_GET_BLOBS;

use super::doubles::{Fixture, Node, ScriptedOpens, Step, digest_of, text_of};
use crate::profile::ReceiveError;

#[tokio::test]
async fn a_first_page_of_64_never_opening_blobs_is_confirmed_and_the_65th_is_read_on_the_next_poll()
{
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        let fixture = Fixture::new();
        let node = Node::default();
        let opens = ScriptedOpens::default();
        let garbage: Vec<Vec<u8>> = (0..MAX_GET_BLOBS)
            .map(|index| vec![u8::try_from(index).unwrap(); 40])
            .collect();
        for blob in &garbage {
            opens.script(blob, &[Step::Refuses(|| ReceiveError::NoActiveHolder)]);
            node.put(source, blob.clone());
        }
        let honest = b"the 65th blob, an honest message".to_vec();
        node.put(source, honest.clone());
        let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

        let first = receiver.poll().await.unwrap();

        assert!(first.is_none(), "the page held nothing that opens");
        let confirms = node.confirms();
        assert_eq!(confirms.len(), 1, "one confirm of the whole page");
        assert_eq!(confirms[0].digests.len(), MAX_GET_BLOBS);
        assert!(!confirms[0].digests.contains(&digest_of(&honest)));
        assert_eq!(
            node.held(source),
            vec![honest.clone()],
            "the page is deleted"
        );

        let second = receiver.poll().await.unwrap();

        assert_eq!(
            text_of(second),
            honest,
            "the 65th blob opens on the next poll"
        );
    }
}
