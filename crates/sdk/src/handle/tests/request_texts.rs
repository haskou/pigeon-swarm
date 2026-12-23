// SPDX-License-Identifier: AGPL-3.0-only
//! The texts of a message request through the owned handle: the texts of one request, oldest first
//! and with the local time of each, whether one was not kept, and a typed error for an account with
//! no request and for a request that does not read back. The requests are the rows that a receive
//! leaves, and no call may reach the connector double.

use pigeon_crypto::mothers;

use super::{
    contact_list::{home_with, of, running},
    fixture::within,
    message_requests::{FIRST_SEEN, requested},
};
use crate::{
    MessageRequestText, MessageRequestTexts, Profile, error::DeleteRequestError,
    handle::HandleError, test_profile_net::Peer,
};

/// Keeps `text`, opened at `time_ms`, with the request of `peer`. Whether it was kept.
fn keep(profile: &Profile, peer: &Peer, time_ms: u64, text: &str) -> bool {
    profile.keep_request_text_for_a_test(&peer.account_id(), (time_ms, text.as_bytes()), true)
}

fn times_and_texts(texts: &MessageRequestTexts) -> Vec<(u64, &[u8])> {
    texts
        .texts()
        .iter()
        .map(|kept| (kept.time_ms(), MessageRequestText::text(kept)))
        .collect()
}

#[tokio::test]
async fn the_texts_of_one_request_come_oldest_first_and_never_with_those_of_another() {
    within(async {
        let (mut bob, mut carol) = (None, None);
        let home = home_with(|profile| {
            let first = requested(profile, mothers::provisioning_b(), FIRST_SEEN);
            let second = requested(profile, mothers::provisioning_c(), FIRST_SEEN + 1);
            // The clock was set back between the two texts: the order is the one they came in.
            assert!(keep(profile, &first, 2_000, "hello"));
            assert!(keep(profile, &second, 3_000, "from another"));
            assert!(keep(profile, &first, 1_000, "are you there?"));
            (bob, carol) = (Some(first), Some(second));
        });
        let (bob, carol) = (of(&bob.unwrap()), of(&carol.unwrap()));
        let (handle, script) = running(&home).await;

        let of_bob = handle.message_request_texts(&bob).await.unwrap();
        let of_carol = handle.message_request_texts(&carol).await.unwrap();

        assert_eq!(
            times_and_texts(&of_bob),
            [
                (2_000, b"hello".as_slice()),
                (1_000, b"are you there?".as_slice())
            ]
        );
        assert_eq!(
            times_and_texts(&of_carol),
            [(3_000, b"from another".as_slice())]
        );
        assert!(!of_bob.text_not_kept() && !of_carol.text_not_kept());
        let moved_out: Vec<_> = of_bob
            .into_texts()
            .into_iter()
            .map(MessageRequestText::into_text)
            .collect();
        assert_eq!(moved_out[0].as_slice(), b"hello");
        assert_eq!(script.dialled_at("outbound").len(), 0);
        assert_eq!(script.dialled_at("directory").len(), 0);
    })
    .await;
}

#[tokio::test]
async fn a_request_that_dropped_a_text_says_so_and_one_with_no_text_is_empty() {
    within(async {
        let (mut full, mut empty) = (None, None);
        let home = home_with(|profile| {
            let peer = requested(profile, mothers::provisioning_b(), FIRST_SEEN);
            assert!(keep(profile, &peer, 1, &"x".repeat(60_000)));
            assert!(!keep(profile, &peer, 2, &"y".repeat(10_000)));
            full = Some(peer);
            empty = Some(requested(
                profile,
                mothers::provisioning_c(),
                FIRST_SEEN + 1,
            ));
        });
        let (handle, _script) = running(&home).await;

        let kept = handle
            .message_request_texts(&of(&full.unwrap()))
            .await
            .unwrap();
        let none = handle
            .message_request_texts(&of(&empty.unwrap()))
            .await
            .unwrap();

        assert_eq!((kept.texts().len(), kept.text_not_kept()), (1, true));
        assert_eq!((none.texts().len(), none.text_not_kept()), (0, false));
    })
    .await;
}

#[tokio::test]
async fn an_account_with_no_request_and_a_damaged_request_have_an_error_of_their_own() {
    within(async {
        let mut damaged = None;
        let home = home_with(|profile| {
            let peer = requested(profile, mothers::provisioning_b(), FIRST_SEEN);
            assert!(keep(profile, &peer, 1, "hello"));
            profile.damage_request_text_for_a_test(&peer.account_id());
            damaged = Some(peer);
        });
        let damaged = of(&damaged.unwrap());
        let unknown = of(&Peer::new(mothers::provisioning_c()));
        let (handle, _script) = running(&home).await;

        let none = handle.message_request_texts(&unknown).await;
        let refused = handle.message_request_texts(&damaged).await;

        assert!(matches!(none, Err(HandleError::NoMessageRequest)));
        assert!(matches!(refused, Err(HandleError::MessageRequestDamaged)));
        // The delete reads no text, so it is the way out.
        handle.delete_message_request(&damaged).await.unwrap();
        let gone = handle.message_request_texts(&damaged).await;
        assert!(matches!(gone, Err(HandleError::NoMessageRequest)));
        let again = handle.delete_message_request(&damaged).await;
        assert!(matches!(
            again,
            Err(HandleError::DeleteRequest(DeleteRequestError::NotARequest))
        ));

        handle.close().await.unwrap();
        let closed = handle.message_request_texts(&damaged).await;
        assert!(matches!(closed, Err(HandleError::Closed)));
    })
    .await;
}
