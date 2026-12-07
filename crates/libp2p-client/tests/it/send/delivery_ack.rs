// SPDX-License-Identifier: AGPL-3.0-only
//! The delivery acknowledgement against the real `pigeon-node` binary (ADR
//! 0021 section 2.6.2): the receiving device acknowledges a text of an
//! accepted correspondent with an acknowledgement-only message, held back by
//! the jittered first delay of the outbox and sent by its drain into the
//! sender's mailbox; the sender's copy then reads as acknowledged. A message
//! request gets no acknowledgement before it is accepted and its sender's grant arrived
//! (`request_ack.rs` follows that chain from the request on).

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

use pigeon_crypto::clock::Clock;
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{DeliveryState, messenger::Delivery};

use super::{Device, bob_has_granted_alice};
use crate::support::{
    contact::Contact, networks::network, node_process::NodeProcess, username::roles_of,
};

/// The system clock moved forward by the seconds a test sets.
#[derive(Default)]
pub(super) struct AheadClock {
    seconds: AtomicU64,
}

impl AheadClock {
    pub(super) fn move_ahead(&self, seconds: u64) {
        self.seconds.store(seconds, Ordering::SeqCst);
    }
}

impl Clock for AheadClock {
    fn now(&self) -> SystemTime {
        SystemClock.now() + Duration::from_secs(self.seconds.load(Ordering::SeqCst))
    }
}

/// Past the longest first delay of the default outbox settings (30 s, of
/// which jitter takes at most half): the acknowledgement is due then.
pub(super) const PAST_THE_FIRST_DELAY: u64 = 31;

#[tokio::test(flavor = "multi_thread")]
async fn a_text_is_acknowledged_after_the_first_delay_and_reads_as_acknowledged() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let bobs_clock = Arc::new(AheadClock::default());
    let mut alice_device = Device::start(&alice, Libp2pConnector, &roles).await;
    let mut bob_device = Device::start_with_clock(
        &bob,
        Libp2pConnector,
        &roles,
        Arc::clone(&bobs_clock) as Arc<dyn Clock>,
    )
    .await;
    // Alice's first text was a message request: Bob read it before he accepted her, so it was
    // acknowledged only once he accepted her and her grant reached him.
    let request = bob_has_granted_alice(&mut alice_device, &mut bob_device).await;

    let second = alice_device.send(&bob_device.card, b"second").await;
    assert_eq!(second.devices(), &[(bob.device, Delivery::Put)]);
    let id = second.copies()[0].id;
    assert_eq!(
        alice_device.messenger.outbox_state(&id).unwrap(),
        Some(DeliveryState::Sent)
    );
    assert_eq!(bob_device.next_message().await, b"second");

    // The acknowledgements are queued and wait the first delay.
    let early = bob_device
        .messenger
        .resend_queued(
            &mut bob_device.inbox,
            &alice.account_id,
            &alice_device.card,
            &network(),
        )
        .await
        .unwrap();
    assert_eq!(early.sent(), 0, "the first try waits");
    bobs_clock.move_ahead(PAST_THE_FIRST_DELAY);
    let due = bob_device
        .messenger
        .resend_queued(
            &mut bob_device.inbox,
            &alice.account_id,
            &alice_device.card,
            &network(),
        )
        .await
        .unwrap();
    assert_eq!(
        due.sent(),
        2,
        "two acknowledgement-only copies: the text and the message request"
    );

    alice_device.next_control().await;
    alice_device.next_control().await;
    for id in [id, request] {
        assert_eq!(
            alice_device.messenger.outbox_state(&id).unwrap(),
            Some(DeliveryState::Acknowledged)
        );
    }
}
