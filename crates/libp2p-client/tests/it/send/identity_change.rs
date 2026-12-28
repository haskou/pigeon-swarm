// SPDX-License-Identifier: AGPL-3.0-only
//! An identity change of a contact, shown by a hostile node (spec section 3.2,
//! "Verification"). The holder of Bob's seed signs a conflict
//! `IdentityDoc` (mode (a): Bob's account and identity key with another
//! post-quantum key) and a `DeviceList` only those keys verify.
//!
//! Under `AccountId` v2 (spec section 3.13.7) the keys of such a document do
//! not hash to its account, so a real `pigeon-node` refuses to publish it
//! and a card that names it is refused before the contact rules. A
//! hostile node serves it all the same: here it is a double of the directory
//! port that answers the two records of Bob from the conflict bytes and passes
//! every other request to the real node. The test hands what that node served
//! to the contact rules of Alice's profile, which mark Bob as changed: a verified Bob is then blocked on every outbound path, also
//! after the profile is opened again, and an unverified one is sent to with a
//! warning (T-H2), but only when it was accepted before: the writer of an open
//! message request is refused until its safety number is reconfirmed. No
//! verifier is relaxed.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::ids::lower_devices;
use pigeon_proto::directory::RecordKind as WireRecordKind;
use pigeon_sdk::AccountId;
use std::{path::PathBuf, sync::Arc, time::Duration};

use crate::support::faulty::{FaultPlan, Faulty, Op, Rule};
use pigeon_core::account::Account;
use pigeon_crypto::{
    identity_records::RecordSigner, mothers, registration_id::RegistrationId,
    safety_number::SafetyNumber,
};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::{DirectoryResponse, ErrorCode};
use pigeon_sdk::RecordKind;
use pigeon_sdk::{
    ContactCard, DeviceAccount, InboxOutcome, Messenger, NodeRoles, Profile, PublishRequest,
    Receiver,
    directory::{DirectoryClient, FetchKind, OwnAccount},
    error::{SdkError, TransportError},
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL},
    port::{DirectoryConnector, NodeConnector},
};

use super::roles_of;
use crate::support::{
    self,
    displayed_seed::confirm_new_identity,
    message,
    networks::{lower_network, network},
    node_process::NodeProcess,
};

const PASSWORD: &str = "identity change test password";
/// How long a receive waits for a message that must come.
const WAIT: Duration = Duration::from_secs(30);
/// How long a receive waits for a message that must not come: every send
/// before it was refused before anything was sealed.
const QUIET: Duration = Duration::from_secs(3);

/// The profile file of a person in `directory`.
fn profile_path(directory: &tempfile::TempDir) -> PathBuf {
    directory.path().join("profile.db")
}

/// One account's first device, published the way F01 does it, with the seed
/// kept so the test can play its holder.
struct Person {
    profile: Profile,
    handle: DeviceAccount,
    account: Account,
    account_id: AccountId,
    /// The folder of the profile file, removed when the person is dropped.
    directory: tempfile::TempDir,
}

impl Person {
    async fn published_at(address: &str) -> Self {
        let (confirmed, seed) = confirm_new_identity();
        let directory = tempfile::tempdir().unwrap();
        let path = profile_path(&directory);
        let mut identity = confirmed
            .open_profile_in(
                &path,
                PASSWORD.as_bytes(),
                &support::test_cost_environment(),
            )
            .unwrap();
        identity
            .publish(
                &crate::support::connector(),
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![b"public".to_vec()],
                    one_time_prekeys: 3,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let profile = Profile::open_existing_in(
            &path,
            PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        profile
            .create_mailbox_for_test(&network(), &SystemClock)
            .unwrap();
        let handle = profile.device_account().unwrap();
        let account =
            Account::from_seed_bytes(seed.canonical.as_bytes(), RegistrationId::generate())
                .unwrap();
        Self {
            account_id: handle.account_id().unwrap(),
            profile,
            handle,
            account,
            directory,
        }
    }

    /// The profile file closed and opened again, the way the next run opens it.
    fn reopened(self) -> Self {
        let Self {
            profile,
            account,
            account_id,
            directory,
            ..
        } = self;
        drop(profile);
        let profile = Profile::open_existing_in(
            &profile_path(&directory),
            PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        Self {
            handle: profile.device_account().unwrap(),
            profile,
            account,
            account_id,
            directory,
        }
    }

    /// The user verifies `peer` with the number both of them show.
    fn verifies(&self, peer: &Self) {
        let number =
            SafetyNumber::between(self.account.keys().unwrap(), peer.account.keys().unwrap())
                .unwrap();
        self.profile
            .verify_contact(&self.handle, &peer.account_id, number.digits())
            .unwrap();
    }

    /// The conflict records of this account, signed by the holder of its
    /// seed: the `IdentityDoc` (mode (a)) at version 1 with [`foreign_pq`], and
    /// a `DeviceList` of the same devices that only those keys verify.
    fn conflict_records(&self) -> (Vec<u8>, Vec<u8>) {
        let records = self
            .profile
            .published_records(&self.account_id)
            .unwrap()
            .unwrap();
        let devices = lower_devices(records.kept_list(), &self.account);
        let list = RecordSigner::conflicting_device_list_for_tests(
            &self.account.identity().unwrap(),
            self.account.keys().unwrap(),
            &foreign_pq(),
            2,
            &devices,
        )
        .unwrap();
        (self.conflict_doc(1), list)
    }

    /// The conflict `IdentityDoc` (mode (a)) of this account at `version`.
    fn conflict_doc(&self, version: u64) -> Vec<u8> {
        RecordSigner::conflicting_identity_doc_for_tests(
            &self.account.identity().unwrap(),
            self.account.keys().unwrap(),
            &foreign_pq(),
            version,
            vec![lower_network()],
        )
        .unwrap()
    }

    /// The directory of the node at `address` as a hostile node shows it:
    /// this account's two records are its conflict records.
    async fn changed_at(&self, address: &str) -> DirectoryClient<Hostile> {
        let (identity_doc, device_list) = self.conflict_records();
        let rules = hostile_rules(*self.account_id.as_bytes(), identity_doc, device_list);
        DirectoryClient::new(Faulty::new(
            crate::support::connector()
                .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
                .await
                .unwrap(),
            FaultPlan::new(rules),
        ))
    }

    /// Hands the two records `directory` serves for `peer` to the contact
    /// rules, as a front end does with what a node served.
    async fn accepts_what_is_served(
        &self,
        directory: &mut DirectoryClient<Hostile>,
        peer: &Self,
    ) -> Result<(), SdkError> {
        let account = *peer.account_id.as_bytes();
        let doc = directory
            .fetch_record(FetchKind::IdentityDoc, account)
            .await
            .unwrap();
        let list = directory
            .fetch_device_list(account)
            .await
            .unwrap()
            .of_contact(&OwnAccount::of_profile(&self.profile))
            .unwrap();
        self.profile
            .accept_contact(&peer.account_id, &doc, &list)
            .map(|_| ())
    }
}

/// The post-quantum key of test account C of the shared mothers, which no
/// person of these tests is: the key an identity change carries.
fn foreign_pq() -> pigeon_crypto::identity_pq::IdentityPqKey {
    Account::from_seed_bytes(mothers::provisioning_c(), RegistrationId::generate())
        .unwrap()
        .identity_pq()
        .unwrap()
}

/// A directory connection that shows a hostile node's records.
type Hostile = Faulty<<Libp2pConnector as DirectoryConnector>::Node>;

/// The rules of a hostile node: the real node, but the
/// `IdentityDoc` and the `DeviceList` of one account are answered with the
/// bytes it holds, records that no honest node stores. Every other request goes
/// to the real node.
fn hostile_rules(account_id: [u8; 32], identity_doc: Vec<u8>, device_list: Vec<u8>) -> [Rule; 2] {
    let plant = |kind, record| {
        Rule::on(Op::FetchRecord(kind))
            .of(account_id)
            .answers(DirectoryResponse::FetchRecord { record })
    };
    [
        plant(WireRecordKind::IdentityDoc, identity_doc),
        plant(WireRecordKind::DeviceList, device_list),
    ]
}

/// A person's messenger, the one receiver of its mailbox and its card.
struct Device<'profile> {
    profile: &'profile Profile,
    messenger: Messenger<'profile, Libp2pConnector>,
    inbox: Receiver<
        'profile,
        <Libp2pConnector as NodeConnector>::Own,
        <Libp2pConnector as NodeConnector>::Outbound,
    >,
    card: ContactCard,
}

impl<'profile> Device<'profile> {
    async fn start(person: &'profile Person, roles: &NodeRoles) -> Self {
        let messenger = Messenger::new(
            crate::support::connector(),
            &person.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        let inbox = messenger.publish_inbox(&network(), roles).await.unwrap();
        let card = messenger
            .contact_card(&pigeon_sdk::NetworkId::public(), roles)
            .await
            .unwrap();
        Self {
            profile: &person.profile,
            messenger,
            inbox,
            card,
        }
    }

    async fn send(
        &mut self,
        to: &ContactCard,
        text: &[u8],
    ) -> Result<pigeon_sdk::messenger::SendReport, SdkError> {
        self.messenger
            .send(&mut self.inbox, to, &network(), text)
            .await
    }

    /// The next outcome within `wait` that is not a control message.
    async fn next_within(&mut self, wait: Duration) -> Result<InboxOutcome, SdkError> {
        loop {
            match self.inbox.receive(wait, MIN_RECEIVE_POLL_INTERVAL).await? {
                InboxOutcome::Control => {}
                other => return Ok(other),
            }
        }
    }

    async fn next_message(&mut self) -> Vec<u8> {
        let outcome = self.next_within(WAIT).await.unwrap();
        message(self.profile, outcome).to_vec()
    }

    /// Waits until a control message (a grant-only message) was read.
    async fn next_control(&mut self) {
        while !matches!(
            self.inbox
                .receive(WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap(),
            InboxOutcome::Control
        ) {}
    }

    /// Nothing but control messages arrive within [`QUIET`].
    async fn receives_nothing(&mut self) {
        assert_eq!(
            self.next_within(QUIET).await.err(),
            Some(SdkError::NothingReceived)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_real_node_refuses_to_publish_a_conflict_doc() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (_other_node, other_address) = NodeProcess::identities_and_mailboxes();
    let alice = Person::published_at(&address).await;
    let bob = Person::published_at(&address).await;
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, &roles).await;
    let mut bob_device = Device::start(&bob, &roles).await;
    // Above the version Bob published, so the node that holds his document
    // reaches the account step and not the version floor.
    let doc = bob.conflict_doc(2);

    // The node that holds Bob's real document, and one that never saw the
    // account (the first-store attack with a mode (a) document).
    for at in [&address, &other_address] {
        let mut directory = DirectoryClient::new(
            crate::support::connector()
                .connect_directory(pigeon_sdk::port::NetworkEntry::public(), at)
                .await
                .unwrap(),
        );
        let refused = directory
            .publish_record(
                RecordKind::IdentityDoc,
                doc.clone(),
                bob.profile.send_permit_for_test().unwrap(),
            )
            .await;
        assert!(
            matches!(
                refused,
                Err(TransportError::DirectoryRefused {
                    code: ErrorCode::Invalid,
                    ..
                })
            ),
            "{refused:?}"
        );
    }
    let mut other = DirectoryClient::new(
        crate::support::connector()
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), &other_address)
            .await
            .unwrap(),
    );
    assert!(
        other
            .fetch_record(FetchKind::IdentityDoc, *bob.account_id.as_bytes())
            .await
            .is_err(),
        "the node that never saw Bob pinned nothing"
    );

    let sent = alice_device.send(&bob_device.card, b"after").await.unwrap();

    assert!(!sent.identity_changed());
    assert!(
        !alice
            .profile
            .contact_trust(&bob.account_id)
            .unwrap()
            .changed()
    );
    assert_eq!(bob_device.next_message().await, b"after");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_conflict_served_by_a_hostile_node_marks_and_blocks_after_reopen() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let alice = Person::published_at(&address).await;
    let bob = Person::published_at(&address).await;
    let roles = roles_of(&address);
    let mut bob_device = Device::start(&bob, &roles).await;
    {
        let mut alice_device = Device::start(&alice, &roles).await;
        alice_device
            .messenger
            .add_contact(&pigeon_sdk::NetworkId::public(), &bob_device.card)
            .await
            .unwrap();
        alice.verifies(&bob);
        let mut hostile = bob.changed_at(&address).await;

        let marking = alice.accepts_what_is_served(&mut hostile, &bob).await;
        let next = alice_device.send(&bob_device.card, b"never sent").await;

        assert!(
            matches!(marking, Err(SdkError::PeerRecord(_))),
            "the profile refuses the records that showed the change: {marking:?}"
        );
        assert_eq!(next.err(), Some(SdkError::VerifiedIdentityChanged));
    }
    let alice = alice.reopened();
    let trust = alice.profile.contact_trust(&bob.account_id).unwrap();
    assert!(trust.verified() && trust.changed(), "{trust:?}");
    let mut alice_device = Device::start(&alice, &roles).await;

    let through_the_honest_node = alice_device.send(&bob_device.card, b"never sent").await;

    assert_eq!(
        through_the_honest_node.err(),
        Some(SdkError::VerifiedIdentityChanged)
    );
    bob_device.receives_nothing().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn every_outbound_path_refuses_a_verified_changed_contact() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let alice = Person::published_at(&address).await;
    let bob = Person::published_at(&address).await;
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, &roles).await;
    let mut bob_device = Device::start(&bob, &roles).await;
    // Bob reads Alice's first message and accepts her: she holds his grant, so
    // her next send would go by `Put`.
    alice_device.send(&bob_device.card, b"first").await.unwrap();
    assert_eq!(bob_device.next_message().await, b"first");
    let accepted = bob_device
        .messenger
        .accept(&mut bob_device.inbox, &alice_device.card, &network())
        .await
        .unwrap()
        .into_reply()
        .unwrap();
    assert!(accepted.taken_for_every_device());
    alice_device.next_control().await;
    alice.verifies(&bob);
    // Alice holds a session with Bob, so a send asks no node for his records:
    // the change reaches her profile with what the hostile node served.
    let mut hostile = bob.changed_at(&address).await;
    let marking = alice.accepts_what_is_served(&mut hostile, &bob).await;
    assert!(
        matches!(marking, Err(SdkError::PeerRecord(_))),
        "the contact rules refuse the records and mark the change: {marking:?}"
    );

    let by_put = alice_device.send(&bob_device.card, b"by put").await;
    // Bob's mailbox moves to a new write key: a `Put` with the grant Alice
    // holds would be `DENIED` and recovered through her own mailbox and the
    // intro queue.
    let mailbox = bob.profile.mailbox_for_test(&network()).unwrap().unwrap();
    bob.profile
        .rotate_mailbox_for_test(&mailbox, &SystemClock)
        .unwrap();
    drop(
        bob_device
            .messenger
            .publish_inbox(&network(), &roles)
            .await
            .unwrap(),
    );
    let after_denied = alice_device
        .send(&bob_device.card, b"after a rotation")
        .await;
    let accept = alice_device
        .messenger
        .accept(&mut alice_device.inbox, &bob_device.card, &network())
        .await;
    let block = Some(SdkError::VerifiedIdentityChanged);
    assert_eq!(by_put.err(), block);
    assert_eq!(after_denied.err(), block);
    assert_eq!(accept.err(), block);
    bob_device.receives_nothing().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unverified_changed_contact_is_sent_to_with_the_warning() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let alice = Person::published_at(&address).await;
    let bob = Person::published_at(&address).await;
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, &roles).await;
    let mut bob_device = Device::start(&bob, &roles).await;
    alice_device
        .messenger
        .add_contact(&pigeon_sdk::NetworkId::public(), &bob_device.card)
        .await
        .unwrap();
    let mut hostile = bob.changed_at(&address).await;
    let marking = alice.accepts_what_is_served(&mut hostile, &bob).await;
    assert!(
        matches!(marking, Err(SdkError::PeerRecord(_))),
        "an unverified contact keeps the refusal of the records: {marking:?}"
    );
    assert!(
        alice
            .profile
            .contact_trust(&bob.account_id)
            .unwrap()
            .changed()
    );

    let warned = alice_device.send(&bob_device.card, b"after").await.unwrap();

    assert!(warned.identity_changed());
    assert_eq!(warned.devices().len(), 1);
    assert!(matches!(
        warned.devices()[0].1,
        Delivery::Put | Delivery::Intro
    ));
    assert_eq!(bob_device.next_message().await, b"after");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_of_a_changed_account_is_accepted_only_after_its_number_was_reconfirmed() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let alice = Person::published_at(&address).await;
    let bob = Person::published_at(&address).await;
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, &roles).await;
    let mut bob_device = Device::start(&bob, &roles).await;
    bob_device
        .send(&alice_device.card, b"may I?")
        .await
        .unwrap();
    assert_eq!(alice_device.next_message().await, b"may I?");
    let mut hostile = bob.changed_at(&address).await;
    let marking = alice.accepts_what_is_served(&mut hostile, &bob).await;
    assert!(
        matches!(marking, Err(SdkError::PeerRecord(_))),
        "{marking:?}"
    );

    let accept = alice_device
        .messenger
        .accept(&mut alice_device.inbox, &bob_device.card, &network())
        .await;
    let sent = alice_device.send(&bob_device.card, b"never sent").await;
    let added = alice_device
        .messenger
        .add_contact(&pigeon_sdk::NetworkId::public(), &bob_device.card)
        .await;

    let refusal = Some(SdkError::ChangedIdentityNotAccepted);
    assert_eq!(accept.err(), refusal);
    assert_eq!(sent.err(), refusal);
    assert_eq!(added.err(), refusal);
    assert!(!alice.profile.is_correspondent(&bob.account_id).unwrap());
    bob_device.receives_nothing().await;

    let number = alice
        .profile
        .contact_safety_number(&alice.handle, &bob.account_id)
        .unwrap();
    alice
        .profile
        .reconfirm_contact(&alice.handle, &bob.account_id, number.digits())
        .unwrap();
    let accepted = alice_device
        .messenger
        .accept(&mut alice_device.inbox, &bob_device.card, &network())
        .await
        .unwrap()
        .into_reply()
        .unwrap();

    assert!(accepted.taken_for_every_device() && !accepted.identity_changed());
    assert!(alice.profile.is_correspondent(&bob.account_id).unwrap());
    alice_device.send(&bob_device.card, b"yes").await.unwrap();
    assert_eq!(bob_device.next_message().await, b"yes");
}
