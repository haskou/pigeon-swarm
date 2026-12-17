// SPDX-License-Identifier: AGPL-3.0-only
//! The check of a mailbox subscribe with real keys and real signatures: only the
//! key of the registration, for this node and this nonce, opens the stream, and
//! `still_holds` ends at a registration that changed. The intro subscribe and
//! the work of every refusal are `tests/integration/constant_work.rs`.

use std::sync::Arc;

use libp2p::PeerId;
use pigeon_crypto::{
    mailbox_key::MailboxKey, mailbox_notify_proof::MailboxNotifySubscribe,
    mailbox_registration::MailboxRegistration, mailbox_write_key::MailboxWriteKey,
};
use pigeon_proto::{challenge::ChallengeNonce, mailbox_v1::notify::NotifySubscribe};

use crate::{
    notify::{NoticeKey, SubscribeAuth},
    registry::{MailboxRegistry, MemoryMailboxRegistry, tests::open},
};

const NONCE: ChallengeNonce = ChallengeNonce::new([7; 32]);

struct Holder {
    key: MailboxKey,
}

impl Holder {
    fn new() -> Self {
        Self {
            key: MailboxKey::generate_for_tests().unwrap(),
        }
    }

    fn record(&self, version: u64) -> MailboxRegistration {
        let write_key = MailboxWriteKey::generate_for_tests().unwrap();
        MailboxRegistration::sign(&self.key, version, &write_key.public_key().unwrap()).unwrap()
    }

    fn subscribe(&self, node: &PeerId, nonce: &ChallengeNonce) -> NotifySubscribe {
        let signed = MailboxNotifySubscribe::sign(&self.key, &node.to_bytes(), nonce).unwrap();
        NotifySubscribe::Mailbox(signed.to_wire())
    }
}

struct Fixture {
    node: PeerId,
    registry: Arc<MemoryMailboxRegistry>,
    auth: SubscribeAuth,
}

fn fixture() -> Fixture {
    let node = PeerId::random();
    let registry = Arc::new(MemoryMailboxRegistry::new());
    let auth = SubscribeAuth::new(&node, registry.clone(), None).unwrap();
    Fixture {
        node,
        registry,
        auth,
    }
}

fn register(fixture: &Fixture, holder: &Holder, version: u64) {
    fixture
        .registry
        .register(&holder.record(version), open(8))
        .unwrap();
}

#[test]
fn the_holder_of_a_registered_mailbox_is_authorised_for_its_stream() {
    let fixture = fixture();
    let holder = Holder::new();
    register(&fixture, &holder, 1);
    let authorised = fixture
        .auth
        .verify(&holder.subscribe(&fixture.node, &NONCE), &NONCE)
        .unwrap();
    let id = holder.key.public_key().unwrap().mailbox_id();
    assert_eq!(authorised.key(), NoticeKey::Mailbox(id));
}

#[test]
fn an_unknown_mailbox_with_a_good_proof_is_not_authorised() {
    let fixture = fixture();
    let holder = Holder::new();
    assert!(
        fixture
            .auth
            .verify(&holder.subscribe(&fixture.node, &NONCE), &NONCE)
            .is_none()
    );
}

#[test]
fn a_removed_registration_is_not_authorised() {
    let fixture = fixture();
    let holder = Holder::new();
    register(&fixture, &holder, 1);
    fixture
        .registry
        .remove(&holder.key.public_key().unwrap().mailbox_id())
        .unwrap();
    assert!(
        fixture
            .auth
            .verify(&holder.subscribe(&fixture.node, &NONCE), &NONCE)
            .is_none()
    );
}

#[test]
fn a_proof_for_another_nonce_node_or_key_is_not_authorised() {
    let fixture = fixture();
    let holder = Holder::new();
    register(&fixture, &holder, 1);
    let other_nonce = ChallengeNonce::new([8; 32]);
    let authorise = |subscribe: &NotifySubscribe, nonce: &ChallengeNonce| {
        fixture.auth.verify(subscribe, nonce).is_some()
    };
    assert!(authorise(&holder.subscribe(&fixture.node, &NONCE), &NONCE));
    // Signed for another nonce, or checked against another one.
    assert!(!authorise(
        &holder.subscribe(&fixture.node, &other_nonce),
        &NONCE
    ));
    assert!(!authorise(
        &holder.subscribe(&fixture.node, &NONCE),
        &other_nonce
    ));
    // Signed for another node.
    assert!(!authorise(
        &holder.subscribe(&PeerId::random(), &NONCE),
        &NONCE
    ));
    // Signed by another key for the same mailbox id.
    let NotifySubscribe::Mailbox(mut layout) = Holder::new().subscribe(&fixture.node, &NONCE)
    else {
        unreachable!()
    };
    let NotifySubscribe::Mailbox(own) = holder.subscribe(&fixture.node, &NONCE) else {
        unreachable!()
    };
    layout.mailbox_id = own.mailbox_id;
    assert!(!authorise(&NotifySubscribe::Mailbox(layout), &NONCE));
}

#[test]
fn an_intro_subscribe_is_not_authorised_by_a_node_that_serves_no_intro_queue() {
    use pigeon_proto::mailbox_v1::notify::IntroNotifySubscribe;
    let fixture = fixture();
    let subscribe = NotifySubscribe::Intro(IntroNotifySubscribe {
        account_id: [1; 32],
        device_id: 1,
        auth_proof: [2; 64],
    });
    assert!(fixture.auth.verify(&subscribe, &NONCE).is_none());
}

#[test]
fn the_authorisation_holds_until_the_registration_changes() {
    let fixture = fixture();
    let holder = Holder::new();
    register(&fixture, &holder, 1);
    let authorised = fixture
        .auth
        .verify(&holder.subscribe(&fixture.node, &NONCE), &NONCE)
        .unwrap();
    assert!(fixture.auth.still_holds(&authorised));
    register(&fixture, &holder, 2);
    assert!(!fixture.auth.still_holds(&authorised), "a rotation");
}

#[test]
fn the_authorisation_ends_with_a_removal() {
    let fixture = fixture();
    let holder = Holder::new();
    register(&fixture, &holder, 1);
    let authorised = fixture
        .auth
        .verify(&holder.subscribe(&fixture.node, &NONCE), &NONCE)
        .unwrap();
    fixture
        .registry
        .remove(&holder.key.public_key().unwrap().mailbox_id())
        .unwrap();
    assert!(!fixture.auth.still_holds(&authorised));
}
