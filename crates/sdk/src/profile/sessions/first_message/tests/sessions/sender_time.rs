// SPDX-License-Identifier: AGPL-3.0-only
//! The sender time of a text on real profiles (ADR 0021 section 2.6.2): the seal stamps the time
//! it is given into the payload, and a send stamps every copy with the time of the history row of
//! the send. The receiver reads it back through the test hook of the open
//! (`receive::seen_times::collect`); the SDK never hands it to a caller.
//! Real `SQLCipher` files, real libsignal sessions, real signed records; the doubles are the
//! directory connection and the mesh of the nodes.

use pigeon_core::payload::BlobSource;

use super::{history::node_of, *};
use crate::{
    ContactCard, Messenger, NodeRoles, profile::sessions::first_message::received::seen_times,
    test_network::SENT_MS,
};

/// `party` opens `sealed` as one of its own mailbox or intro queue; the sender times the open saw.
pub(super) fn open_and_read_times(
    party: &Party,
    sealed: &[u8],
    source: BlobSource,
) -> Vec<Option<u64>> {
    let (_armed, seen) = seen_times::collect();
    party
        .profile
        .inbox(clock())
        .read_handing(&party.account, sealed, source)
        .unwrap();
    seen.borrow().clone()
}

#[tokio::test]
async fn a_text_is_sealed_with_the_time_it_is_given_and_the_receiver_reads_it_back() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let (peer, device_id) = (bob.account_id(), bob.account.device_id());
    alice.holds_the_contact(&bob);
    let handle = alice.profile.device_account().unwrap();

    let sealed = alice
        .profile
        .seal_for_device(
            &handle,
            &mut bob.served,
            &peer,
            SdkDeviceId::from_crypto(device_id),
            b"hello bob",
            SENT_MS,
            &alice.profile.use_for_tests(b"public"),
            SdkSizeClass::MailboxPut,
            clock(),
            None,
        )
        .await
        .unwrap();

    assert_eq!(
        open_and_read_times(&bob, &sealed, BlobSource::Mailbox),
        [Some(SENT_MS)]
    );
}

#[tokio::test]
async fn a_send_stamps_its_copy_with_the_time_of_its_history_row() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let node = node_of(&mut bob);
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let address = format!(
        "/ip4/10.0.0.1/tcp/4001/p2p/{}",
        crate::test_network::fixed_peer_id(1)
    );
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger
        .publish_inbox(
            &network,
            &NodeRoles::choose(std::slice::from_ref(&address)).unwrap(),
        )
        .await
        .unwrap();
    let card = ContactCard::new_crypto(&bob.account_id(), &[address]).unwrap();

    messenger
        .send(&mut inbox, &card, &network, b"to bob")
        .await
        .unwrap();

    let history = alice
        .profile
        .history_page(&bob.account_id(), None, 10)
        .unwrap();
    let row_time = history.messages()[0].time_ms();
    let intros = mesh.stored_intros();
    assert_eq!(intros.len(), 1);
    assert_eq!(
        open_and_read_times(&bob, &intros[0].blob, BlobSource::IntroQueue),
        [Some(row_time)]
    );
}
