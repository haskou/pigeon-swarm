// SPDX-License-Identifier: AGPL-3.0-only
//! The send of an unsent text through the handle: its message has the row, and the text is in one
//! place at a time.

use super::{
    super::{
        fixture::{card_of, network, roles, start, within},
        net::Script,
    },
    bob_id, home_with_bob, read_through, text,
};
use crate::{
    error::{SdkError, UnsentRefused},
    handle::{HandleError, HistoryMessage, HistoryPageSize},
};

#[tokio::test]
async fn an_unsent_text_is_sent_through_the_handle_and_is_in_one_place_at_a_time() {
    within(async {
        let (home, script) = (home_with_bob(), Script::new());
        let handle = start(&home, &script).await;
        let public = network(b"public");
        let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
        let card = card_of(bob_id().as_crypto());
        let first = handle.store_unsent(&bob_id(), &public, text("first"), None);
        let first = first.await.unwrap().history_row();
        let second = handle.store_unsent(&bob_id(), &public, text("second"), None);
        let second = second.await.unwrap().history_row();

        let sent = handle.send_unsent(receiver, &card, first).await.unwrap();

        assert_eq!(sent.history_row(), Some(first));
        assert_eq!(read_through(&handle).await, [(second, "second".to_owned())]);
        let page = handle.history_page(&bob_id(), None, HistoryPageSize::default());
        let page = page.await.unwrap();
        let texts: Vec<&[u8]> = page.messages().iter().map(HistoryMessage::text).collect();
        assert_eq!(texts, [b"first"]);
        let again = handle.send_unsent(receiver, &card, first).await;
        assert!(
            matches!(
                again,
                Err(HandleError::Sdk(SdkError::UnsentRefused(
                    UnsentRefused::NotThere
                )))
            ),
            "{again:?}"
        );
        handle.close_receiver(receiver).await.unwrap();
        let closed = handle.send_unsent(receiver, &card, second).await;
        assert!(
            matches!(closed, Err(HandleError::UnknownReceiver)),
            "{closed:?}"
        );
        assert_eq!(read_through(&handle).await.len(), 1, "the text stays");
        handle.close().await.unwrap();
    })
    .await;
}
