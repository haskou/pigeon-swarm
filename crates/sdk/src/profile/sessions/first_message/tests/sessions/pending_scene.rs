// SPDX-License-Identifier: AGPL-3.0-only
//! The scene of the tests of the kept text (ADR 0021 section 2.6.2, "Pending"): Alice, a stored
//! contact for Bob, a node whose directory the test takes down and brings back, and a clock the
//! test moves. The keys, sessions and records are real; the node is the mesh double.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, UNIX_EPOCH},
};

use pigeon_core::outbox::state::DeliveryState as CoreState;
use pigeon_platform::clock::ManualClock;

use super::{
    confirmation::{alices_devices, alices_list},
    history::{OneNode, SharedDirectory, node_of},
    outbox_paths::{OwnPost, Watched, roles},
    outbox_resend::card_at,
    revoked_support::key_of,
    *,
};
use crate::{
    ContactCard, DeliveryState, Messenger, ResendReport, SafetyNumber,
    identifiers::AccountId as SdkAccountId,
    messenger::{MessageId, SendReport},
    port::NodeConnector,
    test_support::mesh::Mesh,
};

/// The age limit of a kept text at the default settings: seven days.
pub(super) const MAX_AGE: Duration = Duration::from_hours(24 * 7);

type Inbox<'a> =
    crate::Receiver<'a, <Watched as NodeConnector>::Own, <Watched as NodeConnector>::Outbound>;

/// Alice with Bob stored as a contact, on a clock the test moves.
pub(super) struct Kept<'a> {
    pub(super) alice: &'a Party,
    pub(super) messenger: Messenger<'a, Watched>,
    pub(super) inbox: Inbox<'a>,
    pub(super) card: ContactCard,
    pub(super) network: SdkNetworkId,
    pub(super) account: SdkAccountId,
    pub(super) mesh: Mesh,
    pub(super) directory: Arc<Mutex<MemoryDirectory>>,
    pub(super) directory_up: Arc<AtomicBool>,
    pub(super) directory_budget: Arc<AtomicUsize>,
    /// What the own mailbox serves.
    pub(super) post: OwnPost,
    pub(super) clock: ManualClock,
}

pub(super) fn start() -> ManualClock {
    ManualClock::at(UNIX_EPOCH + Duration::from_hours(500_000))
}

/// Alice and Bob on profiles whose wall clock is `clock`, and the node that serves Bob's records.
pub(super) async fn parties(clock: &ManualClock) -> (Party, Party, OneNode) {
    let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
    let alice = party_in("alice", 3, 1, &environment).await;
    let mut bob = party_in("bob", 3, 1, &environment).await;
    let node = node_of(&mut bob);
    (alice, bob, node)
}

/// Bob with a second device: both are listed (the list is served by both directories), the node
/// serves the bundle of device 1 until the test swaps in the directory returned beside it, which
/// serves the bundle of device 2.
pub(super) async fn two_devices(
    clock: &ManualClock,
) -> (Party, Party, Party, OneNode, MemoryDirectory) {
    let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
    let alice = party_in("alice", 3, 1, &environment).await;
    let mut bob = party_in("bob", 3, 1, &environment).await;
    let mut second = party_in("bob", 3, 2, &environment).await;
    let list = both_devices_list(&bob, &second, FIRST_VERSION + 1);
    second
        .served
        .publish_record_proto(
            RecordKind::IdentityDoc,
            bob.identity_doc.clone(),
            crate::port::SendPermit::for_test(),
        )
        .await
        .unwrap();
    super::confirmation::serve_list(&mut bob, list.clone()).await;
    super::confirmation::serve_list(&mut second, list).await;
    let node = node_of(&mut bob);
    let second_directory = std::mem::replace(
        &mut second.served,
        DirectoryClient::new(MemoryDirectory::default()),
    )
    .into_node();
    (alice, bob, second, node, second_directory)
}

/// The list of Bob's account at `version` that names `first` and `second`.
pub(super) fn both_devices_list(first: &Party, second: &Party, version: u64) -> Vec<u8> {
    let mut devices = alices_devices(first);
    devices
        .add(second.account.device_id(), key_of(second))
        .unwrap();
    alices_list(first, version, &devices)
}

impl<'a> Kept<'a> {
    /// Alice accepted Bob as a contact (his list was fetched once, nothing was sent) and the
    /// directory is up.
    pub(super) async fn stored(
        alice: &'a Party,
        bob: &Party,
        node: OneNode,
        clock: ManualClock,
    ) -> Self {
        let run = Self::looked_up(alice, bob, node, clock).await;
        alice.profile.accept_request_for_a_test(&bob.account_id());
        run
    }

    /// As [`Kept::stored`], and Alice only looked Bob up: she holds him as a contact and never
    /// accepted him.
    pub(super) async fn looked_up(
        alice: &'a Party,
        bob: &Party,
        node: OneNode,
        clock: ManualClock,
    ) -> Self {
        Self::open(alice, bob, node, clock, true).await
    }

    /// As [`Kept::stored`], and Alice has never heard of Bob.
    pub(super) async fn stranger(
        alice: &'a Party,
        bob: &Party,
        node: OneNode,
        clock: ManualClock,
    ) -> Self {
        Self::open(alice, bob, node, clock, false).await
    }

    async fn open(
        alice: &'a Party,
        bob: &Party,
        node: OneNode,
        clock: ManualClock,
        known: bool,
    ) -> Self {
        let (mesh, directory) = (node.mesh.clone(), Arc::clone(&node.directory));
        let directory_up = Arc::new(AtomicBool::new(true));
        let directory_budget = Arc::new(AtomicUsize::new(usize::MAX));
        let post = OwnPost::default();
        let watched = Watched {
            node,
            reads: Arc::new(AtomicUsize::new(0)),
            directory_up: Arc::clone(&directory_up),
            directory_budget: Arc::clone(&directory_budget),
            post: post.clone(),
        };
        let messenger =
            Messenger::new(watched, &alice.profile, Arc::new(clock.wall_clock())).unwrap();
        let network = SdkNetworkId::from_proto(public());
        let inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
        let card = card_at(bob, 1);
        if known {
            messenger
                .confirm_senders(&crate::NetworkId::public(), &card)
                .await
                .unwrap();
        }
        Self {
            alice,
            messenger,
            inbox,
            card,
            network,
            account: SdkAccountId::from_crypto(bob.account_id()),
            mesh,
            directory,
            directory_up,
            directory_budget,
            post,
            clock,
        }
    }

    pub(super) fn down(&self) {
        self.directory_up.store(false, Ordering::SeqCst);
    }

    pub(super) fn up(&self) {
        self.directory_up.store(true, Ordering::SeqCst);
    }

    /// The node serves `directory` from now on.
    pub(super) fn swap_directory(&self, directory: MemoryDirectory) {
        *self.directory.lock().unwrap() = directory;
    }

    /// The node serves `list` as the list of Bob from now on.
    pub(super) async fn serve(&self, list: Vec<u8>) {
        DirectoryClient::new(SharedDirectory::of(Arc::clone(&self.directory)))
            .publish_record_proto(
                RecordKind::DeviceList,
                list,
                crate::port::SendPermit::for_test(),
            )
            .await
            .unwrap();
    }

    pub(super) fn pass(&self, time: Duration) {
        self.clock.advance(time);
    }

    pub(super) async fn send(&mut self, text: &[u8]) -> Result<SendReport, SdkError> {
        self.messenger
            .send(&mut self.inbox, &self.card, &self.network, text)
            .await
    }

    pub(super) async fn resend(&mut self) -> Result<ResendReport, SdkError> {
        self.messenger
            .resend_queued(&mut self.inbox, &self.account, &self.card, &self.network)
            .await
    }

    pub(super) fn state(&self, id: &MessageId) -> Option<DeliveryState> {
        self.messenger.outbox_state(id).unwrap()
    }

    pub(super) fn core(&self, id: &MessageId) -> Option<CoreState> {
        self.alice.profile.copy_state(&id.to_core()).unwrap()
    }

    /// The names of the kept texts the profile holds.
    pub(super) fn pending_names(&self) -> Vec<String> {
        self.alice
            .profile
            .database
            .names_with_prefix("outbox.p.v1.")
            .unwrap()
    }

    /// Every request any node was sent so far: intros, puts and directory requests.
    pub(super) fn requests(&self) -> usize {
        self.mesh.intro_attempts()
            + self.mesh.all_put_attempts()
            + self.directory.lock().unwrap().requests.len()
    }
}

/// `from` reconfirms `peer` with the number both show: the mark of an identity change is cleared.
pub(super) fn reconfirms(from: &Party, peer: &Party) {
    let number =
        SafetyNumber::between(from.account.keys().unwrap(), peer.account.keys().unwrap()).unwrap();
    from.profile
        .reconfirm_contact_crypto(
            &from.profile.device_account().unwrap(),
            &peer.account_id(),
            number.digits(),
        )
        .unwrap();
}

/// The account removed this device of `alice`: the own list she observes revokes her key and
/// names another device.
pub(super) fn remove_own_device(alice: &Party) {
    alice
        .profile
        .keep_created_records(
            &alice.account_id(),
            &alice.identity_doc,
            &alice.device_list,
            &crate::identity::AccountCreation::for_tests(),
        )
        .unwrap();
    let mut devices = alices_devices(alice);
    devices
        .add(
            DeviceId::new(2).unwrap(),
            pigeon_crypto::mothers::device_auth_public_key(),
        )
        .unwrap();
    devices.revoke(&key_of(alice)).unwrap();
    alice
        .profile
        .observe_received_own_list(
            &alice.account_id(),
            alice.account.keys().unwrap(),
            &alices_list(alice, FIRST_VERSION + 1, &devices),
        )
        .unwrap();
}
