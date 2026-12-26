// SPDX-License-Identifier: AGPL-3.0-only
//! The existing device's side of device linking on the real wire (ADR 0025 sections
//! 2.7 and 2.8, ADR 0021 section 2.7): the `sdk` against the real `pigeon-node` binary
//! over TCP on the loopback address. The seed, the records, the temporary identity,
//! the bundle, the libsignal sessions and the node's checks are the real ones; the new
//! device is played by the test with the `pigeon-crypto` functions the next card
//! wraps. The profiles derive at the test cost of ADR 0002 section 2.3
//! (`support::test_cost_environment`), so the module runs outside the `argon2-heavy`
//! group.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;
use crate::support::ids::{sdk_device, sdk_temporary_id};

use std::{sync::Arc, time::SystemTime};

use libp2p::{Multiaddr, multiaddr::Protocol};
use pigeon_crypto::{
    clock::Clock,
    identity_records::linking_bundle::{
        temporary::{TemporaryIdentity, sign_linking_bundle},
        verified::VerifiedLinkingBundle,
    },
    local_protection::MonotonicClock,
};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_platform::monotonic::ManualMonotonicClock as ManualMonotonic;
use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_sdk::{
    LinkingCode, LinkingError, SendError,
    error::TransportError,
    linking::{NewDeviceLinking, PENDING_LINKING_TIMEOUT, Watch},
    port::{LinkingConnector, LinkingNode},
};
use support::existing::Existing;
use support::{LinkingHolder, node_process::NodeProcess};

/// The new device: a temporary identity whose bundle is published at `address`.
struct NewDevice {
    identity: TemporaryIdentity,
    bundle: VerifiedLinkingBundle,
    code: zeroize::Zeroizing<String>,
}

async fn new_device_publishing(address: &str) -> NewDevice {
    let identity = TemporaryIdentity::generate(&SystemClock).unwrap();
    let bundle = sign_linking_bundle(&identity, support::now_ms()).unwrap();
    let mut node = crate::support::connector()
        .connect_linking(&pigeon_sdk::NetworkId::public(), address)
        .await
        .unwrap();
    node.publish_linking_bundle(&bundle).await.unwrap();
    let code = identity.with_nonce(|nonce| {
        LinkingCode::new(
            address,
            &sdk_temporary_id(&identity),
            *bundle.fingerprint().as_bytes(),
            *nonce,
        )
        .unwrap()
        .to_text()
    });
    NewDevice {
        identity,
        bundle,
        code,
    }
}

/// The same, as the SDK publishes it on the new device.
async fn linking_published_at(address: &str) -> NewDeviceLinking<Libp2pConnector> {
    NewDeviceLinking::publish(
        crate::support::connector(),
        &[address.to_owned()],
        Arc::new(SystemClock),
        Arc::new(ManualMonotonic::stopped()) as Arc<dyn MonotonicClock>,
    )
    .await
    .expect("the invitation is published")
}

/// An existing device with one mailbox, published at `address`, whose linking
/// state is on the clocks of the test.
async fn existing_at(
    address: &str,
    clock: &Arc<ManualClock>,
    monotonic: &Arc<ManualMonotonic>,
) -> Existing {
    let existing = Existing::published_at(
        address,
        Arc::clone(clock) as Arc<dyn Clock>,
        Arc::clone(monotonic) as Arc<dyn MonotonicClock>,
    )
    .await;
    existing.registered_mailbox(address).await;
    existing
}

fn manual_clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::at(SystemTime::now()))
}

fn device(clock: &Arc<ManualClock>) -> LinkingHolder {
    LinkingHolder::new(
        Arc::clone(clock) as Arc<dyn Clock>,
        Arc::new(ManualMonotonic::stopped()) as Arc<dyn MonotonicClock>,
    )
}

/// The check code the new device shows for its bundle: the one another existing
/// device computes from the bundle it fetches from the node.
async fn shown_by(new: &NewDevice) -> String {
    let holder = device(&manual_clock());
    let mut linking = holder.lock().await;
    let offer = linking
        .offer(&crate::support::connector(), &new.code)
        .await
        .unwrap();
    offer.check_code().to_display_text()
}

#[tokio::test]
async fn the_new_device_reads_and_opens_the_provisioning_the_existing_device_put() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let mut new = linking_published_at(&address).await;
    let existing = existing_at(
        &address,
        &manual_clock(),
        &Arc::new(ManualMonotonic::stopped()),
    )
    .await;

    let offer = existing
        .lock()
        .await
        .offer(&crate::support::connector(), &new.code().unwrap().to_text())
        .await
        .expect("E1 to E7 against the real node");
    let temporary_id = offer.temporary_id();
    let shown = new.check_code().unwrap();
    assert_eq!(offer.check_code(), &shown);
    let confirmed = offer.confirm_typed(&shown.to_display_text()).expect("E8");
    let receipt = existing
        .send(confirmed)
        .await
        .expect("E9 against the real node");
    assert_eq!((receipt.grants_sent, receipt.grants_pending), (1, 0));

    // N1 to N5 in one call: libsignal opens the blob at the temporary
    // identity, CB1 binds it to the active device of the verified list, the
    // grants name networks of the `IdentityDoc`, the nonce is the one of the
    // invitation, and the seed it carries is the seed of the sender (N5): a
    // front end cannot read the seed, so the proof is that the SDK accepts it
    // only when the identity derived from it is the sender's.
    assert_eq!(new.poll().await, Ok(Watch::Accepted));
    let accepted = new.accepted().expect("N1 to N5 accept the blob");
    assert_eq!(
        accepted.account_id(),
        existing.account_id(),
        "N5: the seed is the sender's"
    );
    assert_eq!(accepted.identity_doc_bytes(), existing.identity_doc);
    assert_eq!(accepted.device_list_bytes(), existing.device_list);
    assert_eq!(
        accepted.initiator().device_id(),
        sdk_device(existing.account.device_id())
    );
    assert_eq!(new.carried_grant_count(), 1);
    assert_eq!(accepted.total_grants(), 1);

    let mut linking = existing.lock().await;
    let pending = linking.pending().expect("pending linking");
    assert_eq!(pending.temporary_id(), temporary_id);
}

#[tokio::test]
async fn a_code_for_a_bundle_the_node_does_not_hold_is_unknown_or_expired() {
    let (_node, address) = NodeProcess::mailboxes();
    let identity = TemporaryIdentity::generate(&SystemClock).unwrap();
    let bundle = sign_linking_bundle(&identity, support::now_ms()).unwrap();
    let code = identity.with_nonce(|nonce| {
        LinkingCode::new(
            &address,
            &sdk_temporary_id(&identity),
            *bundle.fingerprint().as_bytes(),
            *nonce,
        )
        .unwrap()
        .to_text()
    });
    let holder = device(&manual_clock());
    let mut linking = holder.lock().await;
    let refused = linking.offer(&crate::support::connector(), &code).await;
    assert_eq!(refused.err(), Some(LinkingError::CodeUnknownOrExpired));
}

#[tokio::test]
async fn a_code_that_names_another_node_than_the_one_reached_is_refused() {
    let (_node, address) = NodeProcess::mailboxes();
    let new = new_device_publishing(&address).await;
    let mut other: Multiaddr = address.parse().unwrap();
    other.pop();
    let wrong = other.with(Protocol::P2p(libp2p::PeerId::random()));
    let code = new.identity.with_nonce(|nonce| {
        LinkingCode::new(
            &wrong.to_string(),
            &sdk_temporary_id(&new.identity),
            *new.bundle.fingerprint().as_bytes(),
            *nonce,
        )
        .unwrap()
        .to_text()
    });
    let holder = device(&manual_clock());
    let mut linking = holder.lock().await;
    let refused = linking.offer(&crate::support::connector(), &code).await;
    assert!(matches!(refused.err(), Some(LinkingError::Transport(_))));
}

#[tokio::test]
async fn a_code_with_the_fingerprint_of_another_bundle_is_refused_at_e4() {
    let (_node, address) = NodeProcess::mailboxes();
    let new = new_device_publishing(&address).await;
    let other = new_device_publishing(&address).await;
    let code = new.identity.with_nonce(|nonce| {
        LinkingCode::new(
            &address,
            &sdk_temporary_id(&new.identity),
            *other.bundle.fingerprint().as_bytes(),
            *nonce,
        )
        .unwrap()
        .to_text()
    });
    let holder = device(&manual_clock());
    let mut linking = holder.lock().await;
    let refused = linking.offer(&crate::support::connector(), &code).await;
    assert!(matches!(refused.err(), Some(LinkingError::Bundle(_))));
}

/// Spec section 3.2, step 2: a pasted code is sent after the user's yes to the
/// check code, with nothing typed; the new device reads and accepts what was
/// put.
#[tokio::test]
async fn a_pasted_code_confirmed_by_the_users_yes_is_sent_and_the_new_device_accepts_it() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let mut new = linking_published_at(&address).await;
    let existing = existing_at(
        &address,
        &manual_clock(),
        &Arc::new(ManualMonotonic::stopped()),
    )
    .await;
    let pasted = existing
        .lock()
        .await
        .offer(&crate::support::connector(), &new.code().unwrap().to_text())
        .await
        .unwrap();
    assert_eq!(pasted.check_code(), &new.check_code().unwrap());

    let receipt = existing
        .send(pasted.confirm_displayed_match())
        .await
        .expect("E9 after the yes");

    assert_eq!(receipt.grants_sent, 1);
    assert_eq!(new.poll().await, Ok(Watch::Accepted));
    assert_eq!(
        new.accepted().expect("accepted").account_id(),
        existing.account_id()
    );
}

#[tokio::test]
async fn a_typed_check_code_of_another_device_is_refused_and_nothing_is_put() {
    let (_node, address) = NodeProcess::mailboxes();
    let new = new_device_publishing(&address).await;
    let attacker = new_device_publishing(&address).await;
    let holder = device(&manual_clock());
    let mut linking = holder.lock().await;
    let offer = linking
        .offer(&crate::support::connector(), &new.code)
        .await
        .unwrap();
    let refused = offer.confirm_typed(&shown_by(&attacker).await);
    assert!(matches!(
        refused.err(),
        Some(LinkingError::CheckCodeMismatch)
    ));
    let mut node = crate::support::connector()
        .connect_linking(&pigeon_sdk::NetworkId::public(), &address)
        .await
        .unwrap();
    assert_eq!(
        node.read_linking_intro(&new.identity).await.unwrap(),
        Vec::<Vec<u8>>::new()
    );
}

#[tokio::test]
async fn the_same_code_cannot_be_provisioned_twice() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let new = new_device_publishing(&address).await;
    let existing = existing_at(
        &address,
        &manual_clock(),
        &Arc::new(ManualMonotonic::stopped()),
    )
    .await;
    let offer = existing
        .lock()
        .await
        .offer(&crate::support::connector(), &new.code)
        .await
        .unwrap();
    let confirmed = offer.confirm_typed(&shown_by(&new).await).unwrap();
    existing.send(confirmed).await.unwrap();
    let mut linking = existing.lock().await;
    linking.cancel_pending();
    let refused = linking.offer(&crate::support::connector(), &new.code).await;
    assert_eq!(refused.err(), Some(LinkingError::AlreadyProvisioned));
    let mut node = crate::support::connector()
        .connect_linking(&pigeon_sdk::NetworkId::public(), &address)
        .await
        .unwrap();
    assert_eq!(
        node.read_linking_intro(&new.identity).await.unwrap().len(),
        1,
        "only the first provisioning reached the queue"
    );
}

#[tokio::test]
async fn a_second_linking_is_refused_while_one_is_pending_and_allowed_after_the_timeout() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let first = new_device_publishing(&address).await;
    let second = new_device_publishing(&address).await;
    let clock = manual_clock();
    let monotonic = Arc::new(ManualMonotonic::stopped());
    let existing = existing_at(&address, &clock, &monotonic).await;
    let offer = existing
        .lock()
        .await
        .offer(&crate::support::connector(), &first.code)
        .await
        .unwrap();
    let confirmed = offer.confirm_typed(&shown_by(&first).await).unwrap();
    existing.send(confirmed).await.unwrap();
    let mut linking = existing.lock().await;

    let refused = linking
        .offer(&crate::support::connector(), &second.code)
        .await;
    assert_eq!(refused.err(), Some(LinkingError::LinkingInProgress));

    clock.advance(PENDING_LINKING_TIMEOUT);
    monotonic.advance(PENDING_LINKING_TIMEOUT);
    assert!(linking.pending().is_none());
    // The pending state is over, so the second code is accepted again (the
    // clock of the existing device moved ten minutes; the bundle is older than
    // the window on it, so E6 is what answers now).
    let later = linking
        .offer(&crate::support::connector(), &second.code)
        .await;
    assert_eq!(later.err(), Some(LinkingError::BundleTooOld));
}

#[tokio::test]
async fn a_node_that_refuses_the_ticket_leaves_no_state_and_the_code_usable() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let new = new_device_publishing(&address).await;
    let existing = existing_at(
        &address,
        &manual_clock(),
        &Arc::new(ManualMonotonic::stopped()),
    )
    .await;
    let offer = existing
        .lock()
        .await
        .offer(&crate::support::connector(), &new.code)
        .await
        .unwrap();
    // The invitation is withdrawn between the offer and the send.
    let mut owner = crate::support::connector()
        .connect_linking(&pigeon_sdk::NetworkId::public(), &address)
        .await
        .unwrap();
    owner.close_linking(&new.identity).await.unwrap();
    let shown = offer.check_code().to_display_text();
    let confirmed = offer.confirm_typed(&shown).unwrap();
    let refused = existing.send(confirmed).await;
    assert_eq!(
        refused.err(),
        Some(SendError::Linking(LinkingError::Transport(
            TransportError::Rejected(ErrorCode::Denied)
        )))
    );
    assert!(existing.lock().await.pending().is_none());
}
