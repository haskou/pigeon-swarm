// SPDX-License-Identifier: AGPL-3.0-only
//! Texts that wait for the node of a card the user replaced (ADR 0021 section 2.6.2, rule 6),
//! against real `pigeon-node` binaries that share nothing: they go to the node of the new card
//! with the bytes they were sealed with, before every later text, and each is shown once.

use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{ContactCard, Messenger, messenger::Delivery};

use super::{
    delivery_ack::AheadClock,
    nodes::publish_records_at,
    refused_ticket::PAST_THE_SECOND_WAIT,
    reseal::{Device, Party},
    seen_message::shown_until_quiet,
};
use crate::support::{
    self, bundle_wire::BundleDirectory, networks::network, node_process::NodeProcess,
    recording_connector::Recording, username::roles_of,
};

/// The two nodes of Bob and the node of Alice.
struct Nodes {
    old: NodeProcess,
    old_address: String,
    new_address: String,
    own_address: String,
    _others: [NodeProcess; 2],
}

impl Nodes {
    fn start() -> Self {
        let (old, old_address) = NodeProcess::identities_and_mailboxes();
        let (new, new_address) = NodeProcess::identities_and_mailboxes();
        let (own, own_address) = NodeProcess::identities_and_mailboxes();
        Self {
            old,
            old_address,
            new_address,
            own_address,
            _others: [new, own],
        }
    }

    /// Alice at her node, and Bob with his records, his bundle and one-time prekeys at both of
    /// his: the first poll at the new node gives it the prekeys, as in the application.
    async fn parties(&self) -> (Party, Party) {
        let alice = Party::published_at(&[&self.own_address]).await;
        let bob = Party::published_at(&[&self.old_address]).await;
        publish_records_at(&bob.profile, &bob.account_id, &self.new_address).await;
        let served = BundleDirectory::at(&self.old_address)
            .await
            .fetch_bundle(*bob.account_id.as_bytes(), bob.device.get())
            .await
            .unwrap();
        BundleDirectory::at(&self.new_address)
            .await
            .publish_bundle(served.bundle, bob.profile.send_permit_for_test().unwrap())
            .await
            .unwrap();
        let messenger =
            Messenger::new(support::connector(), &bob.profile, Arc::new(SystemClock)).unwrap();
        let mut inbox = messenger
            .publish_inbox(&network(), &roles_of(&self.new_address))
            .await
            .unwrap();
        assert!(inbox.poll().await.unwrap().is_none(), "nothing waits yet");
        drop(inbox);
        (alice, bob)
    }
}

fn card_at(bob: &Party, address: &str) -> ContactCard {
    ContactCard::new(&bob.account_id, &[address.to_owned()]).unwrap()
}

async fn alices_device<'a>(
    alice: &'a Party,
    nodes: &Nodes,
    connector: &Recording,
    clock: &Arc<AheadClock>,
) -> Device<'a> {
    Device::start(
        alice,
        connector.clone(),
        &roles_of(&nodes.own_address),
        Arc::clone(clock) as Arc<dyn Clock>,
    )
    .await
}

async fn bobs_device<'a>(bob: &'a Party, address: &str) -> Device<'a> {
    Device::on_the_system_clock(bob, Recording::new(), &roles_of(address)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn texts_that_wait_for_a_node_that_died_arrive_in_order_at_the_node_of_the_new_card() {
    let mut nodes = Nodes::start();
    let (alice, bob) = nodes.parties().await;
    let (connector, clock) = (Recording::new(), Arc::new(AheadClock::default()));
    let mut alice_device = alices_device(&alice, &nodes, &connector, &clock).await;
    connector.refuse_every_intro();
    let old_card = card_at(&bob, &nodes.old_address);
    for text in [b"text 1", b"text 2"] {
        let sent = alice_device.send(&old_card, text).await;
        assert_eq!(sent.devices(), &[(bob.device, Delivery::Queued)]);
    }
    connector.pass_intros();
    nodes.old.stop();
    connector.clear();
    clock.move_ahead(PAST_THE_SECOND_WAIT);
    let mut bob_device = bobs_device(&bob, &nodes.new_address).await;

    let report = alice_device.resend(&bob, &bob_device.card).await;
    let third = alice_device.send(&bob_device.card, b"text 3").await;

    assert_eq!((report.sent(), report.to_send()), (2, 0), "{report:?}");
    assert_eq!(third.devices(), &[(bob.device, Delivery::Intro)]);
    assert!(
        connector.whats_at(&nodes.old_address).is_empty(),
        "a node the new card does not name is not asked"
    );
    assert_eq!(
        shown_until_quiet(&mut bob_device).await,
        [b"text 1", b"text 2", b"text 3"],
        "in the order they were typed, each once"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_that_both_nodes_took_is_shown_once() {
    let nodes = Nodes::start();
    let (alice, bob) = nodes.parties().await;
    let (connector, clock) = (Recording::new(), Arc::new(AheadClock::default()));
    let mut alice_device = alices_device(&alice, &nodes, &connector, &clock).await;
    connector.lose_intro_answers();
    let sent = alice_device
        .send(&card_at(&bob, &nodes.old_address), b"text 1")
        .await;
    assert_eq!(sent.devices(), &[(bob.device, Delivery::Queued)]);
    connector.pass_intros();
    clock.move_ahead(PAST_THE_SECOND_WAIT);
    let new_card = card_at(&bob, &nodes.new_address);

    let report = alice_device.resend(&bob, &new_card).await;
    let second = alice_device.send(&new_card, b"text 2").await;

    assert_eq!((report.sent(), report.to_send()), (1, 0), "{report:?}");
    assert_eq!(second.devices(), &[(bob.device, Delivery::Intro)]);
    let mut at_the_old_node = bobs_device(&bob, &nodes.old_address).await;
    assert_eq!(shown_until_quiet(&mut at_the_old_node).await, [b"text 1"]);
    drop(at_the_old_node);
    let mut at_the_new_node = bobs_device(&bob, &nodes.new_address).await;
    assert_eq!(
        shown_until_quiet(&mut at_the_new_node).await,
        [b"text 2"],
        "the second copy of the first text is not shown"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_opens_alone_when_the_node_never_gives_out_the_one_before_it() {
    let nodes = Nodes::start();
    let (alice, bob) = nodes.parties().await;
    let (connector, clock) = (Recording::new(), Arc::new(AheadClock::default()));
    let mut alice_device = alices_device(&alice, &nodes, &connector, &clock).await;
    connector.refuse_every_intro();
    alice_device
        .send(&card_at(&bob, &nodes.old_address), b"text 1")
        .await;
    clock.move_ahead(PAST_THE_SECOND_WAIT);
    let mut bob_device = bobs_device(&bob, &nodes.new_address).await;
    // The new node answers "stored" and gives the first text to nobody.
    connector.hold_intros();
    let report = alice_device.resend(&bob, &bob_device.card).await;
    assert_eq!(report.sent(), 1, "{report:?}");
    connector.pass_intros();

    let second = alice_device.send(&bob_device.card, b"text 2").await;

    assert_eq!(second.devices(), &[(bob.device, Delivery::Intro)]);
    assert_eq!(shown_until_quiet(&mut bob_device).await, [b"text 2"]);
}
