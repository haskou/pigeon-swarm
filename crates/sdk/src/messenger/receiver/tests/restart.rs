// SPDX-License-Identifier: AGPL-3.0-only
//! After a restart the receiver remembers nothing (the digests are in memory
//! only): a blob that was delivered and not yet confirmed, or whose confirm was
//! lost, is read again, refused as a replay (which is permanent), confirmed and
//! shows nothing.

use pigeon_core::{error::CoreError, payload::BlobSource};
use pigeon_crypto::error::CryptoError;

use super::doubles::{Fixture, Node, ScriptedOpens, Step, digest_of, text_of};
use crate::error::CoreCause;
use crate::profile::ReceiveError;

/// A receiver delivers `blob`, the process ends before the confirm, and the
/// receiver of the next start is refused the same blob with `replay`.
async fn restart_over_a_delivered_blob(source: BlobSource, replay: fn() -> ReceiveError) {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"a message that was delivered".to_vec();
    node.put(source, blob.clone());
    {
        let mut before = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
        assert_eq!(text_of(before.poll().await.unwrap()), blob);
    }
    assert_eq!(
        node.held(source),
        vec![blob.clone()],
        "the confirm never went out"
    );
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[Step::Refuses(replay)]);
    let mut after = fixture.receiver_opening(&node, Box::new(opens.clone()));

    let outcome = after.poll().await.unwrap();

    assert!(outcome.is_none(), "a replay shows nothing");
    assert_eq!(opens.times_given(&blob), 1);
    let confirms = node.confirms();
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].digests, vec![digest_of(&blob)]);
    assert!(node.held(source).is_empty(), "the replay is deleted");
}

#[tokio::test]
async fn a_delivered_blob_read_again_after_a_restart_is_confirmed_and_shows_nothing() {
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        // An established session: libsignal refuses a message it already
        // opened. A first message: the one-time prekey or the seen base key.
        restart_over_a_delivered_blob(source, || {
            ReceiveError::Core(CoreCause(CoreError::Crypto(CryptoError::DuplicateMessage)))
        })
        .await;
        restart_over_a_delivered_blob(source, || ReceiveError::PrekeyAlreadySpent).await;
    }
}
