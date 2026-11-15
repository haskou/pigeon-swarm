// SPDX-License-Identifier: AGPL-3.0-only
//! An identity change of a contact, shown by a real `pigeon-node` that never saw
//! the account (spec section 3.2, "Verification"; holder SL-HOLD-PS027-r2,
//! cases C14 and C16, finding F1). The holder of Bob's seed publishes, on a
//! second node, an `IdentityDoc` signed by Bob's identity key that carries
//! another post-quantum key, and a `DeviceList` only those keys verify; that
//! node pins them on first sight. A card that sends Alice there makes her
//! profile mark Bob as changed: a verified Bob is then blocked on every
//! outbound path, also after the profile is opened again, and an unverified one
//! is sent to with a warning.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{path::PathBuf, sync::Arc, time::Duration};

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::AccountId, identity_records::RecordSigner, mothers, registration_id::RegistrationId,
    safety_number::SafetyNumber,
};
use pigeon_net::directory::RecordKind;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    ContactCard, DeviceAccount, InboxOutcome, Libp2pConnector, MailboxVault as _, Messenger,
    NodeRoles, Profile, PublishRequest, Receiver, SizeClass,
    directory::DirectoryClient,
    error::SdkError,
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL},
    port::{DirectoryConnector, NodeConnector},
};

use super::roles_of;
use crate::{
    grants::{network, node},
    support::{displayed_seed::confirm_new_identity, message},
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
        let identity = confirmed.open_profile(&path, PASSWORD.as_bytes()).unwrap();
        identity
            .publish(
                &Libp2pConnector,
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
        let profile = Profile::open(&path, PASSWORD.as_bytes()).unwrap();
        profile.create(&network(), &SystemClock).unwrap();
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
        let profile = Profile::open(&profile_path(&directory), PASSWORD.as_bytes()).unwrap();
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
        let number = SafetyNumber::between(
            &self.account.identity().unwrap().public_key().unwrap(),
            &peer.account.identity().unwrap().public_key().unwrap(),
        )
        .unwrap();
        self.profile
            .verify_contact(&self.handle, &peer.account_id, number.digits())
            .unwrap();
    }

    /// The holder of this seed publishes at `address` an `IdentityDoc` with
    /// the post-quantum key of another seed (test account C of the shared
    /// mothers) and a `DeviceList` of the same devices that only those keys
    /// verify (finding F1).
    async fn publishes_a_changed_identity_at(&self, address: &str) {
        let foreign =
            Account::from_seed_bytes(mothers::provisioning_c(), RegistrationId::generate())
                .unwrap();
        let (identity, foreign_pq) = (
            self.account.identity().unwrap(),
            foreign.identity_pq().unwrap(),
        );
        let devices = self
            .profile
            .published_records(&self.account_id)
            .unwrap()
            .unwrap()
            .device_list()
            .devices()
            .clone();
        let doc = RecordSigner::conflicting_identity_doc_for_tests(
            &identity,
            &foreign_pq,
            1,
            vec![network()],
        )
        .unwrap();
        let list =
            RecordSigner::conflicting_device_list_for_tests(&identity, &foreign_pq, 2, &devices)
                .unwrap();
        let mut directory =
            DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap());
        for (kind, bytes) in [
            (RecordKind::IdentityDoc, doc),
            (RecordKind::DeviceList, list),
        ] {
            directory
                .publish_record(kind, bytes, self.profile.refuse_when_removed().unwrap())
                .await
                .unwrap();
        }
    }
}

/// A person's messenger, the one receiver of its mailbox and its card.
struct Device<'profile> {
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
        let messenger =
            Messenger::new(Libp2pConnector, &person.profile, Arc::new(SystemClock)).unwrap();
        let inbox = messenger.publish_inbox(&network(), roles).await.unwrap();
        let card = messenger.contact_card(roles).await.unwrap();
        Self {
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
        message(self.next_within(WAIT).await.unwrap()).to_vec()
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

/// The card of `person` with the node of its mailbox first and `intro` as its
/// intro node: the directory, the bundle and the intro go to `intro` only.
fn card_through(person: &Person, mailbox: &str, intro: &str) -> ContactCard {
    ContactCard::new(&person.account_id, &[mailbox.to_owned(), intro.to_owned()]).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_conflicting_doc_and_its_list_at_one_node_mark_and_block_after_reopen() {
    let (_node, address) = node();
    let (_other_node, other_address) = node();
    let alice = Person::published_at(&address).await;
    let bob = Person::published_at(&address).await;
    let roles = roles_of(&address);
    let mut bob_device = Device::start(&bob, &roles).await;
    {
        let mut alice_device = Device::start(&alice, &roles).await;
        alice_device.send(&bob_device.card, b"first").await.unwrap();
        assert_eq!(bob_device.next_message().await, b"first");
        alice.verifies(&bob);
        bob.publishes_a_changed_identity_at(&other_address).await;

        let through_the_other_node = alice_device
            .send(&card_through(&bob, &address, &other_address), b"never sent")
            .await;

        assert_eq!(
            through_the_other_node.err(),
            Some(SdkError::VerifiedIdentityChanged),
            "the answer that showed the change is refused with the block"
        );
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
    let (_node, address) = node();
    let (_other_node, other_address) = node();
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
        .unwrap();
    assert!(accepted.delivered_to_all());
    alice_device.next_control().await;
    alice.verifies(&bob);
    bob.publishes_a_changed_identity_at(&other_address).await;
    let marking = alice_device
        .send(&card_through(&bob, &address, &other_address), b"never sent")
        .await;
    assert_eq!(marking.err(), Some(SdkError::VerifiedIdentityChanged));

    let by_put = alice_device.send(&bob_device.card, b"by put").await;
    // Bob's mailbox moves to a new write key: a `Put` with the grant Alice
    // holds would be `DENIED` and recovered through her own mailbox and the
    // intro queue.
    let mailbox = bob.profile.load(&network()).unwrap().unwrap();
    bob.profile.rotate(&mailbox, &SystemClock).unwrap();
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
    let mut directory =
        DirectoryClient::new(Libp2pConnector.connect_directory(&address).await.unwrap());
    let by_intro_seal = alice
        .profile
        .seal_for_device(
            &alice.handle,
            &mut directory,
            &bob.account_id,
            bob.profile.device_id(),
            b"by the intro path",
            &network(),
            SizeClass::IntroQueue,
            Arc::new(SystemClock),
        )
        .await;
    let grants = alice
        .profile
        .accept_correspondent(
            &alice.handle,
            &mut directory,
            &bob.account_id,
            &network(),
            SizeClass::MailboxPut,
            Arc::new(SystemClock),
        )
        .await
        .unwrap();

    let block = Some(SdkError::VerifiedIdentityChanged);
    assert_eq!(by_put.err(), block);
    assert_eq!(after_denied.err(), block);
    assert_eq!(accept.err(), block);
    assert_eq!(by_intro_seal.err(), block);
    assert_eq!(grants.len(), 1, "one grant-only seal per active device");
    for (_, sealed) in grants {
        assert_eq!(sealed.err(), block);
    }
    bob_device.receives_nothing().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unverified_changed_contact_is_sent_to_with_the_warning() {
    let (_node, address) = node();
    let (_other_node, other_address) = node();
    let alice = Person::published_at(&address).await;
    let bob = Person::published_at(&address).await;
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, &roles).await;
    let mut bob_device = Device::start(&bob, &roles).await;
    let before = alice_device
        .send(&bob_device.card, b"before")
        .await
        .unwrap();
    assert!(!before.identity_changed());
    assert_eq!(bob_device.next_message().await, b"before");
    bob.publishes_a_changed_identity_at(&other_address).await;
    let marking = alice_device
        .send(&card_through(&bob, &address, &other_address), b"never sent")
        .await;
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
