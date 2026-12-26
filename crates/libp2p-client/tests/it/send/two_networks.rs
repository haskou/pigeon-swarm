// SPDX-License-Identifier: AGPL-3.0-only
//! A copy by an intro node stays in the network of its send (ADR 0021 section 2.6.2, "The network
//! of a copy"), against the real `pigeon-node` binary, which serves the public network and one
//! private network. Both accounts are in both networks, so a request that named the wrong network
//! would be served there too.

use std::{sync::Arc, time::Duration};

use pigeon_crypto::clock::{Clock, Timer as _, timeout};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::{clock::SystemClock, timer::TokioTimer};
use pigeon_sdk::{
    ContactCard, DeliveryState, InboxOutcome, Messenger, NodeRoles, Receiver, ResendReport,
    directory::{DirectoryClient, FetchKind},
    error::SdkError,
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL},
    port::{DirectoryConnector as _, NodeConnector},
};

use super::{
    WAIT,
    delivery_ack::{AheadClock, PAST_THE_FIRST_DELAY},
};
use crate::support::{
    self, another_account,
    bundle_wire::BundleDirectory,
    contact::Contact,
    invitation::{entry, invitation, peer_id_at},
    message,
    networks::{PUBLIC_NETWORK, named_network, network},
    node_process::NodeProcess,
    username::roles_of,
};

/// The id of the private network of the node (`node_process::PRIVATE_NETWORK`).
const PRIVATE: &[u8] = b"n1";

/// How long the node may take to see an account that its owner added: it looks once a second.
const TAKEN_WITHIN: Duration = Duration::from_secs(30);

type Inbox<'a> = Receiver<
    'a,
    <Libp2pConnector as NodeConnector>::Own,
    <Libp2pConnector as NodeConnector>::Outbound,
>;

/// A new account whose document lists both networks and which the owner of `node` added to the
/// private one, with `token` for its mailbox there.
async fn member(node: &NodeProcess, address: &str, token: &str) -> Contact {
    let contact = Contact::published_in(address, &[PUBLIC_NETWORK, PRIVATE]).await;
    let mut directory = DirectoryClient::new(support::connect_directory(address).await.unwrap());
    let account_id = *contact.account_id.as_bytes();
    let document = directory
        .fetch_record(FetchKind::IdentityDoc, account_id)
        .await
        .unwrap();
    let list = directory.fetch_device_list(account_id).await.unwrap();
    let mut records = Vec::new();
    for record in [document, list.of_contact(another_account()).unwrap()] {
        records.extend(u32::try_from(record.len()).unwrap().to_be_bytes());
        records.extend(record);
    }
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("member");
    pigeon_test_support::files::write(&file, records).unwrap();
    node.add_member(&file);
    timeout(&TokioTimer, TAKEN_WITHIN, async {
        while document_in_the_private_network(&contact, address)
            .await
            .is_err()
        {
            TokioTimer.sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("the private network serves its new member");
    // The program publishes the bundle of a device in the public network only, and a card or a
    // first message needs it in the network of the send.
    let served = BundleDirectory::at(address)
        .await
        .fetch_bundle(account_id, contact.device.get())
        .await
        .unwrap();
    let entry_there = contact.profile.network_entry(&named_network(PRIVATE));
    BundleDirectory::in_network(entry_there.unwrap(), address)
        .await
        .publish_bundle(
            served.bundle,
            contact.profile.send_permit_for_test().unwrap(),
        )
        .await
        .unwrap();
    let text = invitation(token, 0, vec![entry(1, &peer_id_at(address).await)]);
    contact
        .profile
        .keep_admission_token(&named_network(PRIVATE), &text, &SystemClock)
        .unwrap();
    contact
}

/// The document of `contact` as the private network serves it, which it does to a member only.
async fn document_in_the_private_network(
    contact: &Contact,
    address: &str,
) -> Result<Vec<u8>, SdkError> {
    let entry = contact.profile.network_entry(&named_network(PRIVATE))?;
    let node = support::connector()
        .connect_directory(entry, address)
        .await?;
    let account = *contact.account_id.as_bytes();
    Ok(DirectoryClient::new(node)
        .fetch_record(FetchKind::IdentityDoc, account)
        .await?)
}

/// A device with its inbox and its card in the private network.
struct Device<'a> {
    contact: &'a Contact,
    messenger: Messenger<'a, Libp2pConnector>,
    inbox: Inbox<'a>,
    card: ContactCard,
}

impl<'a> Device<'a> {
    async fn start(contact: &'a Contact, roles: &NodeRoles, clock: Arc<dyn Clock>) -> Self {
        let messenger = Messenger::new(support::connector(), &contact.profile, clock).unwrap();
        let private = named_network(PRIVATE);
        let mut inbox = messenger.publish_inbox(&private, roles).await.unwrap();
        // The first read gives the node the one-time prekeys, without which it takes no first
        // message for the device.
        assert!(inbox.poll().await.unwrap().is_none());
        let card = messenger.contact_card(&private, roles).await.unwrap();
        Self {
            contact,
            messenger,
            inbox,
            card,
        }
    }

    async fn next_outcome(&mut self) -> InboxOutcome {
        self.inbox
            .receive(WAIT, MIN_RECEIVE_POLL_INTERVAL)
            .await
            .unwrap()
    }

    async fn next_control(&mut self) {
        let outcome = self.next_outcome().await;
        assert!(matches!(outcome, InboxOutcome::Control));
    }

    async fn resend(&mut self, to: &Device<'_>) -> ResendReport {
        let account = &to.contact.account_id;
        self.messenger
            .resend_queued(&mut self.inbox, account, &to.card, &named_network(PRIVATE))
            .await
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_by_intro_is_read_and_acknowledged_in_its_network_with_the_other_mailbox_unread() {
    let (node, address, tokens) = NodeProcess::with_private_mailboxes(2);
    let alice = member(&node, &address, &tokens[0]).await;
    let bob = member(&node, &address, &tokens[1]).await;
    let roles = roles_of(&address);
    let bobs_clock = Arc::new(AheadClock::default());
    let mut alice_device = Device::start(&alice, &roles, Arc::new(SystemClock)).await;
    let mut bob_device = Device::start(&bob, &roles, Arc::clone(&bobs_clock) as _).await;
    // Alice has a mailbox in the public network, and nothing in this test reads it.
    let _unread = alice_device
        .messenger
        .publish_inbox(&network(), &roles)
        .await
        .unwrap();
    let mut bob_in_public = bob_device
        .messenger
        .publish_inbox(&network(), &roles)
        .await
        .unwrap();

    let sent = alice_device
        .messenger
        .send(
            &mut alice_device.inbox,
            &bob_device.card,
            &named_network(PRIVATE),
            b"hello",
        )
        .await
        .unwrap();

    assert_eq!(sent.devices(), &[(bob.device, Delivery::Intro)], "{sent:?}");
    let id = sent.copies()[0].id;
    assert!(
        bob_in_public.poll().await.unwrap().is_none(),
        "the public network holds no copy"
    );
    let read = bob_device.next_outcome().await;
    assert_eq!(*message(&bob.profile, read), b"hello");
    let accepted = bob_device
        .messenger
        .accept(
            &mut bob_device.inbox,
            &alice_device.card,
            &named_network(PRIVATE),
        )
        .await
        .unwrap();
    assert!(accepted.into_reply().unwrap().taken_for_every_device());
    alice_device.next_control().await;
    bob_device.next_control().await;
    bobs_clock.move_ahead(2 * PAST_THE_FIRST_DELAY);
    let acknowledged = bob_device.resend(&alice_device).await;
    assert_eq!(acknowledged.sent(), 1, "{acknowledged:?}");
    alice_device.next_control().await;
    assert_eq!(
        alice_device.messenger.outbox_state(&id).unwrap(),
        Some(DeliveryState::Acknowledged)
    );
}
