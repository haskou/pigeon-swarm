// SPDX-License-Identifier: AGPL-3.0-only
//! Texts written while the own node was never reached since the start, with the real connector and
//! the real node: they are kept with no inbox open and arrive once the node is back.

use pigeon_sdk::{
    CopyOfRow, DeliveryState, RowDelivery,
    handle::{HistoryMessage, HistoryPageSize},
    messenger::HistoryRowId,
};

use super::*;

async fn stored(handle: &Handle, to: &AccountId, text: &str) -> HistoryRowId {
    let text = OutgoingText::new(text.as_bytes().to_vec()).unwrap();
    let stored = handle.store_unsent(to, &network(), text, None);
    stored.await.unwrap().history_row()
}

/// Where the one copy of the message `row` is.
async fn state(handle: &Handle, row: HistoryRowId) -> CopyOfRow {
    let read = handle.delivery_of_rows(vec![row]).await.unwrap();
    let [Ok(RowDelivery::Copies { devices: 1, copies })] = read.as_slice() else {
        panic!("one device: {read:?}");
    };
    copies[0].copy()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_kept_while_the_own_node_was_down_since_the_start_is_read_once_and_in_order() {
    let (mut node, address) = NodeProcess::busy_identities_and_mailboxes_on_a_fixed_port();
    let roles = roles_of(&address);
    let (alice, bob) = two_devices(&address).await;
    let to = &bob.account.identity;
    alice
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &bob.card)
        .await
        .unwrap();
    bob.handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &alice.card)
        .await
        .unwrap();
    alice.handle.close().await.unwrap();
    node.stop();

    let handle = alice.account.handle().await;
    let mut kept = Vec::new();
    for text in ["first", "second"] {
        let row = stored(&handle, to, text).await;
        let answer = handle.keep_text(to, row).await.unwrap();
        assert_eq!(answer.history_row(), row);
        kept.push(row);
    }
    for row in &kept {
        let pending = CopyOfRow::State(DeliveryState::Pending);
        assert_eq!(state(&handle, *row).await, pending);
    }

    node.restart();
    assert_eq!(node.address(), address, "the same node at the same address");
    let receiver = handle.publish_inbox(&network(), &roles).await.unwrap();
    let report = handle
        .resend_queued(receiver, to, &bob.card, &network())
        .await
        .unwrap();
    assert_eq!((report.sent(), report.failed()), (2, 0), "{report:?}");
    let third = stored(&handle, to, "third").await;
    let sent = handle.send_unsent(receiver, &bob.card, third).await;
    assert!(sent.unwrap().taken_for_every_device());

    for text in ["first", "second", "third"] {
        assert_eq!(bob.next_message().await, text.as_bytes());
    }
    let again = handle
        .resend_queued(receiver, to, &bob.card, &network())
        .await
        .unwrap();
    assert_eq!((again.sent(), again.failed()), (0, 0), "{again:?}");
    // A text sent now is the next one that Bob reads, so none of the three came twice.
    let last = stored(&handle, to, "last").await;
    let sent = handle.send_unsent(receiver, &bob.card, last).await;
    assert!(sent.unwrap().taken_for_every_device());
    assert_eq!(bob.next_message().await, b"last");
    assert!(handle.unsent_texts(to).await.unwrap().texts().is_empty());
    let page = handle.history_page(to, None, HistoryPageSize::default());
    let page = page.await.unwrap();
    let texts: Vec<&[u8]> = page.messages().iter().map(HistoryMessage::text).collect();
    assert_eq!(texts, [&b"last"[..], b"third", b"second", b"first"]);
    handle.close().await.unwrap();
}
