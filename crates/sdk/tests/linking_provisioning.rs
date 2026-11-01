// SPDX-License-Identifier: AGPL-3.0-only
//! The existing device's side of device linking on the real wire (PS-682, ADR
//! 0025 sections 2.7 and 2.8, ADR 0021 section 2.7): the `sdk` against the real
//! `pigeon-node` binary over TCP on the loopback address. The seed, the
//! records, the temporary identity, the bundle, the libsignal sessions and the
//! node's checks are the real ones; the new device is played by the test with
//! the `pigeon-crypto` functions the next card (PS-024) wraps.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use libp2p::{Multiaddr, multiaddr::Protocol};
use pigeon_core::{
    account::Account,
    envelope::Envelope,
    frame::{self, FrameLayout},
    registration::{first_records, network_ids},
};
use pigeon_crypto::{
    clock::Clock,
    device_auth::DeviceAuthKey,
    identity_records::{
        device_list::VerifiedDeviceList,
        identity_doc::VerifiedIdentityDoc,
        linking_bundle::{
            temporary::{TemporaryIdentity, sign_linking_bundle},
            verified::VerifiedLinkingBundle,
        },
    },
    local_protection::MonotonicClock,
    mailbox_write_key::MailboxWriteKey,
    registration_id::RegistrationId,
    session::linking::responder::UnboundProvisioning,
    write_grant::WriteGrant,
};
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_proto::{identity_records::NetworkId, mailbox::MailboxId, mailbox_v1::ErrorCode};
use pigeon_sdk::{
    Libp2pConnector, LinkingCode, LinkingError,
    error::TransportError,
    linking::{
        CarriedGrant, CodeOrigin, GrantSender, OwnDevice, PENDING_LINKING_TIMEOUT, parse_payload,
    },
    linking_code::CheckCode,
    port::{LinkingConnector, LinkingNode},
};
use support::{LinkingHolder, node_process::NodeProcess};

const SEED_TEXT: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

/// The existing device: account (which holds the seed), device key and the records it signed.
struct Existing {
    account: Account,
    device_key: DeviceAuthKey,
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
    verified_list: VerifiedDeviceList,
}

impl Existing {
    fn new() -> Self {
        let account = Account::from_seed_bytes(SEED_TEXT, RegistrationId::generate()).unwrap();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let networks = network_ids(&[b"public".to_vec()]).unwrap();
        let records = first_records(&account, &device_key, networks, &SystemClock).unwrap();
        let doc = VerifiedIdentityDoc::verify(
            &records.identity_doc,
            &account.account_id().unwrap(),
            None,
            None,
        )
        .unwrap();
        let verified_list =
            VerifiedDeviceList::verify(&records.device_list, doc.keys(), None).unwrap();
        Self {
            account,
            device_key,
            identity_doc: records.identity_doc,
            device_list: records.device_list,
            verified_list,
        }
    }

    fn own(&self) -> OwnDevice<'_> {
        OwnDevice {
            account: &self.account,
            device_key: &self.device_key,
            identity_doc: &self.identity_doc,
            device_list: &self.device_list,
            verified_device_list: &self.verified_list,
        }
    }
}

/// The new device: a temporary identity whose bundle is published at `address`.
struct NewDevice {
    identity: TemporaryIdentity,
    bundle: VerifiedLinkingBundle,
    code: String,
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

async fn new_device_publishing(address: &str) -> NewDevice {
    let identity = TemporaryIdentity::generate(&SystemClock).unwrap();
    let bundle = sign_linking_bundle(&identity, now_ms()).unwrap();
    let mut node = Libp2pConnector.connect_linking(address).await.unwrap();
    node.publish_linking_bundle(&bundle).await.unwrap();
    let code = identity.with_nonce(|nonce| {
        LinkingCode::new(
            address,
            &identity.account_id(),
            bundle.fingerprint(),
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

fn grant(sender_byte: u8, network: &[u8]) -> CarriedGrant {
    let key = MailboxWriteKey::generate(None, &SystemClock).unwrap();
    CarriedGrant::new(
        GrantSender::from_parts([sender_byte; 32], [sender_byte ^ 0xFF; 32]),
        WriteGrant::new(
            NetworkId::new(network.to_vec()).unwrap(),
            MailboxId::new([sender_byte; 32]),
            &key,
            1,
        ),
    )
}

fn manual_clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::at(SystemTime::now()))
}

/// A monotonic clock the test moves by hand.
struct ManualMonotonic(Mutex<Duration>);

impl ManualMonotonic {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(Duration::ZERO)))
    }

    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl MonotonicClock for ManualMonotonic {
    fn now(&self) -> Duration {
        *self.0.lock().unwrap()
    }
}

fn device(clock: &Arc<ManualClock>) -> LinkingHolder {
    device_timed_by(clock, &ManualMonotonic::new())
}

fn device_timed_by(clock: &Arc<ManualClock>, monotonic: &Arc<ManualMonotonic>) -> LinkingHolder {
    LinkingHolder::new(
        Arc::clone(clock) as Arc<dyn Clock>,
        Arc::clone(monotonic) as Arc<dyn MonotonicClock>,
    )
}

/// The check code the new device shows for its temporary account.
fn shown_by(new: &NewDevice) -> String {
    CheckCode::of(&new.identity.account_id()).to_display_text()
}

fn node() -> (NodeProcess, String) {
    let node = NodeProcess::spawn();
    let address = node.address();
    (node, address)
}

#[tokio::test]
async fn the_new_device_reads_and_opens_the_provisioning_the_existing_device_put() {
    let (_node, address) = node();
    let new = new_device_publishing(&address).await;
    let existing = Existing::new();
    let clock = manual_clock();
    let holder = device(&clock);
    let mut linking = holder.lock().await;

    let offer = linking
        .offer(&Libp2pConnector, &new.code, CodeOrigin::Pasted)
        .await
        .expect("E1 to E7 against the real node");
    assert_eq!(offer.temporary_account(), &new.identity.account_id());
    let confirmed = offer.confirm_typed(&shown_by(&new)).expect("E8");
    let grants = vec![grant(1, b"public"), grant(2, b"public")];
    let (_profile_directory, profile, authorization) =
        support::confirmed_profile_for_seed(SEED_TEXT);
    let receipt = linking
        .send(confirmed, authorization, &profile, &existing.own(), grants)
        .await
        .expect("E9 against the real node");
    assert_eq!((receipt.grants_sent, receipt.grants_pending), (2, 0));

    // The new device reads its temporary queue: one blob, the full bucket.
    let mut node = Libp2pConnector.connect_linking(&address).await.unwrap();
    let blobs = node.read_linking_intro(&new.identity).await.unwrap();
    let [blob] = blobs.as_slice() else {
        panic!("one blob expected, got {}", blobs.len());
    };
    let envelope = Envelope::decode(blob).unwrap();
    let existing_account = existing.account.account_id().unwrap();
    let unbound = UnboundProvisioning::open(
        &new.identity,
        &existing_account,
        existing.account.device_id(),
        &envelope.ciphertext,
        Arc::new(SystemClock),
    )
    .expect("N1 and N2: libsignal opens it at the temporary identity");
    let binding = frame::binding(unbound.untrusted_frame()).unwrap();
    let initiator = existing
        .verified_list
        .active_device(existing.account.device_id())
        .unwrap();
    let bound = unbound.bind(&initiator, &binding).expect("CB1 binds");

    let layout = FrameLayout::locate(bound.frame()).unwrap();
    assert_eq!(layout.identity_doc(bound.frame()), existing.identity_doc);
    assert_eq!(layout.device_list(bound.frame()), existing.device_list);
    let parsed = parse_payload(layout.payload(bound.frame())).expect("N3");
    assert!(new.identity.nonce_matches(parsed.nonce()), "N4");
    let seed = parsed.seed().expect("N5 canonical seed");
    assert_eq!(
        &seed.identity().unwrap().public_key().unwrap(),
        bound.sender_identity_key(),
        "N5: the seed is the seed of the sender"
    );
    assert_eq!(parsed.grants().len(), 2);
    assert_eq!(parsed.total_grant_count(), 2);

    let pending = linking.pending().expect("pending linking");
    assert_eq!(pending.temporary_account(), &new.identity.account_id());
}

#[tokio::test]
async fn a_code_for_a_bundle_the_node_does_not_hold_is_unknown_or_expired() {
    let (_node, address) = node();
    let identity = TemporaryIdentity::generate(&SystemClock).unwrap();
    let bundle = sign_linking_bundle(&identity, now_ms()).unwrap();
    let code = identity.with_nonce(|nonce| {
        LinkingCode::new(
            &address,
            &identity.account_id(),
            bundle.fingerprint(),
            *nonce,
        )
        .unwrap()
        .to_text()
    });
    let holder = device(&manual_clock());
    let mut linking = holder.lock().await;
    let refused = linking
        .offer(&Libp2pConnector, &code, CodeOrigin::Pasted)
        .await;
    assert_eq!(refused.err(), Some(LinkingError::CodeUnknownOrExpired));
}

#[tokio::test]
async fn a_code_that_names_another_node_than_the_one_reached_is_refused() {
    let (_node, address) = node();
    let new = new_device_publishing(&address).await;
    let mut other: Multiaddr = address.parse().unwrap();
    other.pop();
    let wrong = other.with(Protocol::P2p(libp2p::PeerId::random()));
    let code = new.identity.with_nonce(|nonce| {
        LinkingCode::new(
            &wrong.to_string(),
            &new.identity.account_id(),
            new.bundle.fingerprint(),
            *nonce,
        )
        .unwrap()
        .to_text()
    });
    let holder = device(&manual_clock());
    let mut linking = holder.lock().await;
    let refused = linking
        .offer(&Libp2pConnector, &code, CodeOrigin::Pasted)
        .await;
    assert!(matches!(refused.err(), Some(LinkingError::Transport(_))));
}

#[tokio::test]
async fn a_code_with_the_fingerprint_of_another_bundle_is_refused_at_e4() {
    let (_node, address) = node();
    let new = new_device_publishing(&address).await;
    let other = new_device_publishing(&address).await;
    let code = new.identity.with_nonce(|nonce| {
        LinkingCode::new(
            &address,
            &new.identity.account_id(),
            other.bundle.fingerprint(),
            *nonce,
        )
        .unwrap()
        .to_text()
    });
    let holder = device(&manual_clock());
    let mut linking = holder.lock().await;
    let refused = linking
        .offer(&Libp2pConnector, &code, CodeOrigin::Pasted)
        .await;
    assert!(matches!(refused.err(), Some(LinkingError::Bundle(_))));
}

#[tokio::test]
async fn a_pasted_code_is_not_confirmed_by_eye_and_a_scanned_one_is() {
    let (_node, address) = node();
    let new = new_device_publishing(&address).await;
    let holder = device(&manual_clock());
    let mut linking = holder.lock().await;
    let pasted = linking
        .offer(&Libp2pConnector, &new.code, CodeOrigin::Pasted)
        .await
        .unwrap();
    assert!(matches!(
        pasted.confirm_displayed_match().err(),
        Some(LinkingError::TypedCheckCodeRequired)
    ));
    let scanned = linking
        .offer(&Libp2pConnector, &new.code, CodeOrigin::Scanned)
        .await
        .unwrap();
    assert!(scanned.confirm_displayed_match().is_ok());
}

#[tokio::test]
async fn a_typed_check_code_of_another_device_is_refused_and_nothing_is_put() {
    let (_node, address) = node();
    let new = new_device_publishing(&address).await;
    let attacker = new_device_publishing(&address).await;
    let holder = device(&manual_clock());
    let mut linking = holder.lock().await;
    let offer = linking
        .offer(&Libp2pConnector, &new.code, CodeOrigin::Pasted)
        .await
        .unwrap();
    let refused = offer.confirm_typed(&shown_by(&attacker));
    assert!(matches!(
        refused.err(),
        Some(LinkingError::CheckCodeMismatch)
    ));
    let mut node = Libp2pConnector.connect_linking(&address).await.unwrap();
    assert_eq!(
        node.read_linking_intro(&new.identity).await.unwrap(),
        Vec::<Vec<u8>>::new()
    );
}

#[tokio::test]
async fn the_same_code_cannot_be_provisioned_twice() {
    let (_node, address) = node();
    let new = new_device_publishing(&address).await;
    let existing = Existing::new();
    let clock = manual_clock();
    let holder = device(&clock);
    let mut linking = holder.lock().await;
    let offer = linking
        .offer(&Libp2pConnector, &new.code, CodeOrigin::Pasted)
        .await
        .unwrap();
    let confirmed = offer.confirm_typed(&shown_by(&new)).unwrap();
    let (_profile_directory, profile, authorization) =
        support::confirmed_profile_for_seed(SEED_TEXT);
    linking
        .send(
            confirmed,
            authorization,
            &profile,
            &existing.own(),
            Vec::new(),
        )
        .await
        .unwrap();
    linking.cancel_pending();
    let refused = linking
        .offer(&Libp2pConnector, &new.code, CodeOrigin::Pasted)
        .await;
    assert_eq!(refused.err(), Some(LinkingError::AlreadyProvisioned));
    let mut node = Libp2pConnector.connect_linking(&address).await.unwrap();
    assert_eq!(
        node.read_linking_intro(&new.identity).await.unwrap().len(),
        1,
        "only the first provisioning reached the queue"
    );
}

#[tokio::test]
async fn a_second_linking_is_refused_while_one_is_pending_and_allowed_after_the_timeout() {
    let (_node, address) = node();
    let first = new_device_publishing(&address).await;
    let second = new_device_publishing(&address).await;
    let existing = Existing::new();
    let clock = manual_clock();
    let monotonic = ManualMonotonic::new();
    let holder = device_timed_by(&clock, &monotonic);
    let mut linking = holder.lock().await;
    let offer = linking
        .offer(&Libp2pConnector, &first.code, CodeOrigin::Pasted)
        .await
        .unwrap();
    let confirmed = offer.confirm_typed(&shown_by(&first)).unwrap();
    let (_profile_directory, profile, authorization) =
        support::confirmed_profile_for_seed(SEED_TEXT);
    linking
        .send(
            confirmed,
            authorization,
            &profile,
            &existing.own(),
            Vec::new(),
        )
        .await
        .unwrap();

    let refused = linking
        .offer(&Libp2pConnector, &second.code, CodeOrigin::Pasted)
        .await;
    assert_eq!(refused.err(), Some(LinkingError::LinkingInProgress));

    clock.advance(PENDING_LINKING_TIMEOUT);
    monotonic.advance(PENDING_LINKING_TIMEOUT);
    assert!(linking.pending().is_none());
    // The pending state is over, so the second code is accepted again (the
    // clock of the existing device moved ten minutes; the bundle is older than
    // the window on it, so E6 is what answers now).
    let later = linking
        .offer(&Libp2pConnector, &second.code, CodeOrigin::Pasted)
        .await;
    assert_eq!(later.err(), Some(LinkingError::BundleTooOld));
}

#[tokio::test]
async fn a_node_that_refuses_the_ticket_leaves_no_state_and_the_code_usable() {
    let (_node, address) = node();
    let new = new_device_publishing(&address).await;
    let holder = device(&manual_clock());
    let mut linking = holder.lock().await;
    let offer = linking
        .offer(&Libp2pConnector, &new.code, CodeOrigin::Pasted)
        .await
        .unwrap();
    // The invitation is withdrawn between the offer and the send.
    let mut owner = Libp2pConnector.connect_linking(&address).await.unwrap();
    owner.close_linking(&new.identity).await.unwrap();
    let confirmed = offer.confirm_typed(&shown_by(&new)).unwrap();
    let (_profile_directory, profile, authorization) =
        support::confirmed_profile_for_seed(SEED_TEXT);
    let refused = linking
        .send(
            confirmed,
            authorization,
            &profile,
            &Existing::new().own(),
            Vec::new(),
        )
        .await;
    assert_eq!(
        refused.err(),
        Some(LinkingError::Transport(TransportError::Rejected(
            ErrorCode::Denied
        )))
    );
    assert!(linking.pending().is_none());
}
