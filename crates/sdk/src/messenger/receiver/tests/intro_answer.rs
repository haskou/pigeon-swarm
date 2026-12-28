// SPDX-License-Identifier: AGPL-3.0-only
//! The gate of the grant-only answer to an accepted correspondent's message
//! from the intro queue (spec section 4.5.5, way 2, third bullet; section
//! 4.5.8, "A contact that lost its grant"; state-table row W10). A real profile, real
//! signed records of real accounts and the real correspondents set; no node is
//! asked anything here, which is the point: the checks that decide whether an
//! answer may be sealed all run before any request (row W10, first bullet).
//!
//! The receiver-level cases (what the answer does on the wire, in which order,
//! how often) are in `crates/libp2p-client/tests/it/intro_answer.rs`, against the real node.

use crate::identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId};
use crate::profile::environment::ProfileEnvironment;
use crate::size_class::SizeClass as SdkSizeClass;
use pigeon_core::grants::gate::GrantRefusal as CoreGrantRefusal;
use std::{
    cell::{Cell, RefCell},
    future::{Future, ready},
    path::PathBuf,
    rc::Rc,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_core::{
    account::Account,
    outbound::{OutboundConversation, SendingDevice},
    outbox::inbox_read::OwnMailboxes,
    payload::{BlobSource, OutgoingOwnGrant, OutgoingPayload, SizeClass},
    registration::{FIRST_VERSION, PublicationRoom, network_ids, test_support::first_batch},
};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{
        RecordSigner,
        device_list::{DeviceSet, RemoteDevice},
    },
    mailbox_write_key::MailboxWriteKey,
    mailbox_write_proof::PutSigner,
    mothers,
    registration_id::RegistrationId,
    safety_number::SafetyNumber,
    write_grant::WriteGrant,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::RecordKind;
use pigeon_proto::{
    identity_records::NetworkId, mailbox_id::MailboxId, mailbox_v1::IntroBlobNames,
};

use super::doubles::{Fixture, NamedConnection, Node, OwnConnection};
use crate::test_network::network;
use crate::{
    directory::DirectoryClient,
    error::{IntroSendError, SdkError, TransportError},
    faulty::{FaultPlan, Faulty, Op},
    identity::AccountCreation,
    mailbox_vault::MailboxVault as _,
    messenger::{Opens, ProfileOpens, Receiver},
    peer::fetch_verified_bundle,
    port::{IntroNode, IntroSigner, OutboundNode, OwnIntroQueue, PutPermit, SendPermit},
    profile::{
        Profile, ReceiveError, Received, Replies,
        devices::grants::gate::{IntroAnswer, delete_session_row, session_row},
        test_hook,
    },
    scripted::MemoryDirectory,
    test_support::signing,
};

mod after_open;
mod local_walks;
mod long_text;
mod settle;
mod still_to_tell;
mod strangers;

/// The profile of `fixture` holds the contact of the account of `seed`, whose
/// verified `IdentityDoc` lists `networks`, and returns its one device as a
/// contact sees it. The account is not a correspondent yet.
fn held_peer(fixture: &Fixture, seed: &'static [u8; 64], networks: &[&[u8]]) -> RemoteDevice {
    let account = Account::for_device(
        crate::test_support::seed::from_provisioning(seed).unwrap(),
        DeviceId::new(1).unwrap(),
        RegistrationId::generate(),
    );
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let listed: Vec<Vec<u8>> = networks.iter().map(|name| name.to_vec()).collect();
    let records =
        signing::first_records(&account, &key, network_ids(&listed).unwrap(), &SystemClock)
            .unwrap();
    let contact = fixture
        .scene
        .profile
        .accept_contact_crypto(
            &account.account_id().unwrap(),
            &records.identity_doc,
            &records.device_list,
        )
        .unwrap();
    contact
        .device_list_crypto()
        .active_device(account.device_id())
        .unwrap()
}

/// The device of the profile of `fixture` as a contact of its account sees it.
fn own_device(fixture: &Fixture) -> RemoteDevice {
    let profile = &fixture.scene.profile;
    profile
        .published_records_crypto(&fixture.scene.account_id())
        .unwrap()
        .unwrap()
        .device_list_crypto()
        .active_device(profile.device_id().to_crypto())
        .unwrap()
}

// The gate refuses a device of the own account, even a correspondent

#[test]
fn the_answer_gate_refuses_a_device_of_the_own_account_even_when_it_is_a_correspondent() {
    let fixture = Fixture::new();
    let profile = &fixture.scene.profile;
    let public = network(b"public");
    let peer = held_peer(&fixture, mothers::provisioning_b(), &[b"public"]);
    profile.add_correspondent_crypto(peer.account_id()).unwrap();
    assert_eq!(
        profile.intro_answer_refusal(&peer, &public).unwrap(),
        Ok(()),
        "the control: an accepted correspondent's device passes every check"
    );
    // `seal_refusal` and `send_refusal` alone do not refuse the own account (spec 3.2.1, row
    // W10, implementation column): the answer gate must, whatever the
    // correspondents set holds.
    profile
        .add_correspondent_crypto(&fixture.scene.account_id())
        .unwrap();

    let refused = profile.intro_answer_refusal(&own_device(&fixture), &public);

    assert!(
        !matches!(refused, Ok(Ok(()))),
        "a device of the own account gets no answer: {refused:?}"
    );
}

// The gate refuses a stranger

#[test]
fn the_answer_gate_refuses_a_stranger_and_passes_the_same_device_once_accepted() {
    let fixture = Fixture::new();
    let profile = &fixture.scene.profile;
    let public = network(b"public");
    let stranger = held_peer(&fixture, mothers::provisioning_b(), &[b"public"]);

    let before = profile.intro_answer_refusal(&stranger, &public).unwrap();
    profile
        .add_correspondent_crypto(stranger.account_id())
        .unwrap();
    let after = profile.intro_answer_refusal(&stranger, &public).unwrap();

    assert_eq!(before, Err(CoreGrantRefusal::NotACorrespondent));
    assert_eq!(after, Ok(()), "the control: accepted, the device passes");
}

// The gate refuses a peer whose identity document does not list the network

#[test]
fn the_answer_gate_refuses_a_peer_whose_identity_doc_does_not_list_the_network() {
    let fixture = Fixture::new();
    let profile = &fixture.scene.profile;
    let public = network(b"public");
    let lists_it = held_peer(&fixture, mothers::provisioning_b(), &[b"public"]);
    let lists_another = held_peer(&fixture, mothers::provisioning_c(), &[b"private"]);
    profile
        .add_correspondent_crypto(lists_it.account_id())
        .unwrap();
    profile
        .add_correspondent_crypto(lists_another.account_id())
        .unwrap();

    let passes = profile.intro_answer_refusal(&lists_it, &public).unwrap();
    let refused = profile
        .intro_answer_refusal(&lists_another, &public)
        .unwrap();

    assert_eq!(passes, Ok(()), "the control: the doc lists the network");
    assert_eq!(refused, Err(CoreGrantRefusal::NetworkNotListed));
}

// The receiver-level cases (the open that hands the token, the session row, the committed
// revocation, the removed device): two or three real
// profiles of real accounts, real sessions and signed records. Bob's receiver
// runs over a scripted node and the class N doubles below; the only handler
// that is not the production one is `Handing`, which wraps the production open
// and hands the answer token itself, so that the answer is observed apart from
// the open that makes the token. What Bob did is read from
// his profile: the session row of Alice's device moves when a grant-only blob
// is sealed on it and the node counts every request the receiver makes.

const PASSWORD: &str = "intro answer test password";

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(TestClock)
}

fn seed_of(word: &str) -> Vec<u8> {
    word.bytes().cycle().take(64).collect()
}

fn public() -> NetworkId {
    network(b"public")
}

/// A real profile of one device with its published records and the directory
/// that serves what a node would about it.
pub(super) struct Peer {
    directory: tempfile::TempDir,
    seed: Vec<u8>,
    pub(super) profile: Profile,
    pub(super) account: Account,
    pub(super) identity_doc: Vec<u8>,
    pub(super) device_list: Vec<u8>,
    served: DirectoryClient<MemoryDirectory>,
    /// The ids of its one-time prekeys, in the order the directory hands them out.
    pub(super) one_time_ids: Vec<u32>,
}

pub(super) async fn peer(word: &str, device_id: u8) -> Peer {
    peer_in(word, device_id, &ProfileEnvironment::for_open()).await
}

/// As [`peer`], with the profile opened in `environment` (a test that moves its wall clock).
pub(super) async fn peer_in(word: &str, device_id: u8, environment: &ProfileEnvironment) -> Peer {
    let seed = seed_of(word);
    let directory = tempfile::tempdir().unwrap();
    let profile = Profile::open_or_create_as_device_in(
        &directory.path().join("profile.db"),
        PASSWORD.as_bytes(),
        &seed,
        SdkDeviceId::from_crypto(DeviceId::new(device_id).unwrap()),
        environment,
    )
    .unwrap();
    let account = profile.account(&seed).unwrap();
    let key = profile.device_key_for_test();
    let mut served = DirectoryClient::new(MemoryDirectory::default());
    let mut records = signing::first_records(
        &account,
        key,
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    let batch = first_batch(
        &account.batch_signer(key).unwrap(),
        &mut records.private_prekeys,
        &served.node_peer_id(),
        FIRST_VERSION,
        PublicationRoom::check(0, 3).unwrap(),
    )
    .unwrap();
    profile
        .keep_private_prekeys(&records.private_prekeys)
        .unwrap();
    profile
        .keep_published_records(
            &account.account_id().unwrap(),
            &records.identity_doc,
            &records.device_list,
        )
        .unwrap();
    let (identity_doc, device_list) = (records.identity_doc.clone(), records.device_list.clone());
    let one_time_ids = batch.one_time_prekeys.iter().map(|key| key.id).collect();
    let permit = || crate::port::SendPermit::for_test();
    served
        .publish_record_proto(RecordKind::IdentityDoc, records.identity_doc, permit())
        .await
        .unwrap();
    served
        .publish_record_proto(RecordKind::DeviceList, records.device_list, permit())
        .await
        .unwrap();
    served
        .publish_bundle(records.device_bundle, permit())
        .await
        .unwrap();
    served.publish_prekeys(batch, permit()).await.unwrap();
    Peer {
        directory,
        seed,
        profile,
        account,
        identity_doc,
        device_list,
        served,
        one_time_ids,
    }
}

impl Peer {
    pub(super) fn id(&self) -> AccountId {
        self.account.account_id().unwrap()
    }

    /// The application started again: the profile is dropped and opened from its file in
    /// `environment`.
    pub(super) fn reopened_in(self, environment: &ProfileEnvironment) -> Self {
        drop(self.profile);
        let profile = Profile::open_or_create_as_device_in(
            &self.directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            &self.seed,
            SdkDeviceId::from_crypto(self.account.device_id()),
            environment,
        )
        .unwrap();
        Self { profile, ..self }
    }

    /// The list of this peer's account that removes its device reaches its profile.
    pub(super) fn remove_this_device(&self) {
        self.profile
            .observe_received_own_list(
                &self.id(),
                self.account.keys().unwrap(),
                &removing_list(self),
            )
            .unwrap();
        assert!(matches!(
            self.profile.refuse_sending_when_removed(),
            Err(SdkError::OwnDeviceRemoved)
        ));
    }

    /// What brings the list that removes this device to its profile when it runs, through another
    /// handle of the file opened in `environment`, and then does `after` with that handle.
    pub(super) fn removal_by_another_handle(
        &self,
        environment: &ProfileEnvironment,
        after: impl FnOnce(&Profile) + Send + 'static,
    ) -> impl FnOnce() + Send + 'static {
        let (id, list, seed) = (self.id(), removing_list(self), self.seed.clone());
        let other = Profile::sharing_the_file(|| {
            Profile::open_or_create_as_device_in(
                &self.directory.path().join("profile.db"),
                PASSWORD.as_bytes(),
                &self.seed,
                SdkDeviceId::from_crypto(self.account.device_id()),
                environment,
            )
        })
        .unwrap();
        move || {
            let account = other.account(&seed).unwrap();
            other
                .observe_received_own_list(&id, account.keys().unwrap(), &list)
                .unwrap();
            after(&other);
        }
    }

    /// Every file of the profile, as a copy of its folder.
    pub(super) fn files(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let entries = std::fs::read_dir(self.directory.path()).unwrap();
        let paths = entries.map(|entry| entry.unwrap().path());
        paths
            .map(|path| (path.clone(), std::fs::read(&path).unwrap()))
            .collect()
    }

    /// The application started again in `environment` from `files`, an older copy of the profile.
    pub(super) fn restored_in(
        self,
        files: &[(PathBuf, Vec<u8>)],
        environment: &ProfileEnvironment,
    ) -> Self {
        // Closed before its files are replaced.
        drop(self.profile);
        for (path, bytes) in files {
            pigeon_test_support::files::write(path, bytes).unwrap();
        }
        let profile = Profile::open_or_create_as_device_in(
            &self.directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            &self.seed,
            SdkDeviceId::from_crypto(self.account.device_id()),
            environment,
        )
        .unwrap();
        Self { profile, ..self }
    }

    /// This peer's device as a contact sees it.
    pub(super) fn remote(&self) -> RemoteDevice {
        self.profile
            .published_records_crypto(&self.id())
            .unwrap()
            .unwrap()
            .device_list_crypto()
            .active_device(self.account.device_id())
            .unwrap()
    }

    fn key(&self) -> DeviceAuthPublicKey {
        self.profile.signer().public_key().unwrap()
    }

    /// Another handle of this peer's profile file, the way a second process
    /// would hold it.
    fn other_handle(&self) -> Profile {
        let path = self.directory.path().join("profile.db");
        Profile::sharing_the_file(|| {
            Profile::open_or_create(&path, PASSWORD.as_bytes(), &self.seed)
        })
        .unwrap()
    }

    /// `self` seals `text` for the device of `to` through the directory `to`
    /// serves, as a first message into the intro queue.
    async fn first_message_to(&self, to: &mut Self, text: &[u8]) -> Vec<u8> {
        self.first_message_for(to, text, SdkSizeClass::IntroQueue)
            .await
    }

    /// Stores the records that `peer` published when this peer holds none of its account: a send
    /// of the product stores the contact before it seals.
    fn holds_the_contact(&self, peer: &Self) {
        self.profile
            .hold_contact_for_a_test(&peer.id(), &peer.identity_doc, &peer.device_list);
    }

    /// As [`Peer::first_message_to`], sealed for the queue that `class` names.
    pub(super) async fn first_message_for(
        &self,
        to: &mut Self,
        text: &[u8],
        class: SdkSizeClass,
    ) -> Vec<u8> {
        self.holds_the_contact(to);
        let handle = self.profile.device_account().unwrap();
        let (peer, device_id) = (to.id(), to.account.device_id());
        self.profile
            .seal_for_device(
                &handle,
                &mut to.served,
                &peer,
                SdkDeviceId::from_crypto(device_id),
                text,
                crate::test_network::SENT_MS,
                &self.profile.use_for_tests(b"public"),
                class,
                clock(),
                None,
            )
            .await
            .unwrap()
    }

    /// The row this peer's table holds for `other`, as stored.
    fn row_for(&self, other: &RemoteDevice) -> Option<Vec<u8>> {
        session_row(&self.profile, other)
    }
}

/// A list of `of`'s account at `version`, signed with the account's keys.
fn list_of(of: &Peer, version: u64, devices: &DeviceSet) -> Vec<u8> {
    let identity = of.account.identity().unwrap();
    let identity_pq = of.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    signing::device_list(&signer, version, devices).unwrap()
}

/// The list of `of`'s account that revokes the key of `of`'s device and lists
/// a device 2 instead: what removes the device.
fn removing_list(of: &Peer) -> Vec<u8> {
    let mut devices = DeviceSet::new();
    devices.add(of.account.device_id(), of.key()).unwrap();
    devices
        .add(
            DeviceId::new(2).unwrap(),
            pigeon_crypto::mothers::device_auth_public_key(),
        )
        .unwrap();
    devices.revoke(&of.key()).unwrap();
    list_of(of, 2, &devices)
}

/// The list of `of`'s account at version 2 that revokes the key of its device.
fn revoking_list(of: &Peer) -> Vec<u8> {
    let mut devices = DeviceSet::new();
    devices.add(of.account.device_id(), of.key()).unwrap();
    devices.revoke(&of.key()).unwrap();
    list_of(of, 2, &devices)
}

/// The conflict `IdentityDoc` of `of`'s account: an identity change of `of`.
fn conflicting_doc(of: &Peer) -> Vec<u8> {
    let foreign_pq =
        Account::from_seed_bytes(mothers::provisioning_c(), RegistrationId::generate())
            .unwrap()
            .identity_pq()
            .unwrap();
    RecordSigner::conflicting_identity_doc_for_tests(
        &of.account.identity().unwrap(),
        of.account.keys().unwrap(),
        &foreign_pq,
        FIRST_VERSION,
        network_ids(&[b"public".to_vec()]).unwrap(),
    )
    .unwrap()
}

/// What the class N connection of the receiver was asked to send.
#[derive(Default)]
struct Sent {
    puts: usize,
    intros: usize,
    /// The node refuses every intro send, as one that does not hold the device does.
    refuses_intros: bool,
}

/// The class N connection of Bob's receiver: it takes every `Put` and every
/// intro send, counts them, and reads the intro queue of the node.
///
/// Stays a hand double: it reads and confirms the intro queue through the
/// `NamedConnection` of the test, which `MeshOutbound` (a fixed list, confirm
/// removes nothing) does not.
struct Outbound {
    named: NamedConnection,
    sent: Arc<Mutex<Sent>>,
}

impl OutboundNode for Outbound {
    fn put(
        &mut self,
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.sent.lock().unwrap().puts += 1;
        ready(Ok(()))
    }
}

impl IntroNode for Outbound {
    fn send_intro(
        &mut self,
        _device: &RemoteDevice,
        _blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), IntroSendError>> + Send {
        let mut sent = self.sent.lock().unwrap();
        sent.intros += 1;
        ready(if sent.refuses_intros {
            Err(IntroSendError::TicketRefused)
        } else {
            Ok(())
        })
    }

    fn read_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        self.named.read_own_intro(own, signer)
    }

    fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        names: &IntroBlobNames,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.named.confirm_own_intro(own, names, signer)
    }
}

/// The normal handler of Bob's receiver: the production open, and the token of
/// an answer handed for every blob of the intro queue that opened. `before`
/// runs when the receiver asks for the token: after the open and the keep of a
/// held grant, before anything is answered.
struct Handing<'profile> {
    inner: ProfileOpens<'profile>,
    answers: RemoteDevice,
    opened_from_intro: bool,
    before: Rc<RefCell<Box<dyn FnMut()>>>,
    asked: Rc<Cell<usize>>,
}

impl Opens for Handing<'_> {
    fn open(
        &mut self,
        account: &Account,
        blob: &[u8],
        source: BlobSource,
    ) -> Result<Received, ReceiveError> {
        let opened = self.inner.open(account, blob, source);
        self.opened_from_intro = opened.is_ok() && matches!(source, BlobSource::IntroQueue);
        opened
    }

    fn take_replies(&mut self) -> Replies {
        self.asked.set(self.asked.get() + 1);
        (self.before.borrow_mut())();
        Replies {
            held: self.inner.take_replies().held,
            answer: std::mem::take(&mut self.opened_from_intro)
                .then(|| IntroAnswer::for_a_test(self.answers)),
            ..Replies::default()
        }
    }
}

/// Alice's first message in Bob's intro queue, Bob having accepted her.
struct Scene {
    alice: Peer,
    bob: Peer,
    node: Node,
    first: Vec<u8>,
    plan: FaultPlan,
    sent: Arc<Mutex<Sent>>,
}

/// What a poll of Bob's receiver left.
struct Run {
    /// How many times the receiver asked the handler for the token.
    token_asked: usize,
    /// Bob's row for Alice's device when the receiver asked for the token.
    row_when_asked: Option<Vec<u8>>,
    /// Bob's row for Alice's device after the poll.
    row_after: Option<Vec<u8>>,
    bundles_fetched: usize,
    puts: usize,
    intros: usize,
}

impl Run {
    /// The receiver sealed a grant-only blob on the row: the row moved after
    /// the receiver asked for the token.
    fn sealed(&self) -> bool {
        self.token_asked == 1 && self.row_after.is_some() && self.row_after != self.row_when_asked
    }
}

impl Scene {
    /// Alice has written first and Bob accepted her: Bob holds her contact, has
    /// her as a correspondent and has fetched her list, and her message waits in
    /// his intro queue. Bob holds a mailbox in the public network and a
    /// baseline of his own list.
    async fn new() -> Self {
        let alice = peer("alice", 1).await;
        let mut bob = peer("bob", 1).await;
        bob.profile
            .create(&SdkNetworkId::from_proto(public()), &SystemClock)
            .unwrap();
        crate::profile::test_mailboxes::register_at_the_test_node(&bob.profile, &public());
        bob.profile
            .keep_created_records(
                &bob.id(),
                &bob.identity_doc,
                &bob.device_list,
                &AccountCreation::for_tests(),
            )
            .unwrap();
        let contact = bob
            .profile
            .accept_contact_crypto(&alice.id(), &alice.identity_doc, &alice.device_list)
            .unwrap();
        bob.profile.add_correspondent_crypto(&alice.id()).unwrap();
        bob.profile.note_lists_fetched_for_a_test(&contact);
        let first = alice.first_message_to(&mut bob, b"hello bob").await;
        let node = Node::default();
        node.put(BlobSource::IntroQueue, first.clone());
        Self {
            alice,
            bob,
            node,
            first,
            plan: FaultPlan::default(),
            sent: Arc::default(),
        }
    }

    /// Polls Bob's receiver once; `perturb` runs when the receiver asks the
    /// handler for the token (the open of Alice's message is done by then).
    async fn poll(&mut self, perturb: impl FnMut() + 'static) -> Run {
        let alice = self.alice.remote();
        let observer = self.bob.other_handle();
        let row_when_asked = Rc::new(RefCell::new(None));
        let token_asked = Rc::new(Cell::new(0));
        let before: Box<dyn FnMut()> = Box::new({
            let row = Rc::clone(&row_when_asked);
            let mut perturb = perturb;
            move || {
                *row.borrow_mut() = session_row(&observer, &alice);
                perturb();
            }
        });
        let opens = Handing {
            inner: ProfileOpens::new(
                self.bob
                    .profile
                    .inbox(clock())
                    .reading(&self.bob.profile.use_for_tests(b"public")),
            ),
            answers: alice,
            opened_from_intro: false,
            before: Rc::new(RefCell::new(before)),
            asked: Rc::clone(&token_asked),
        };
        let mailbox = self
            .bob
            .profile
            .load(&SdkNetworkId::from_proto(public()))
            .unwrap()
            .unwrap();
        let counting = Faulty::new(
            std::mem::replace(
                &mut self.alice.served,
                DirectoryClient::new(MemoryDirectory::default()),
            )
            .into_node(),
            self.plan.clone(),
        );
        let mut receiver = Receiver::from_parts(
            &self.bob.profile,
            Arc::new(self.bob.profile.device_account().unwrap()),
            OwnConnection(self.node.clone()),
            Outbound {
                named: NamedConnection(self.node.clone()),
                sent: Arc::clone(&self.sent),
            },
            Box::new(opens),
            mailbox,
            self.bob.profile.linking().clone(),
        )
        .with_clock(clock())
        .with_directory(Box::new(DirectoryClient::new(counting)));

        receiver.poll().await.unwrap();

        let sent = self.sent.lock().unwrap();
        Run {
            token_asked: token_asked.get(),
            row_when_asked: row_when_asked.take(),
            row_after: self.bob.row_for(&alice),
            bundles_fetched: usize::try_from(self.plan.calls(Op::FetchBundle)).unwrap(),
            puts: sent.puts,
            intros: sent.intros,
        }
    }
}

// The answer token: handed at the open, for the intro queue only

/// An own sibling device that sends Bob's device a grant batch, the first message
/// a newly linked device writes.
async fn sibling_blob(sibling: &Peer, to: &mut Peer) -> Vec<u8> {
    let holder = to.remote();
    let keys = sibling.account.keys().unwrap();
    let fetched = fetch_verified_bundle(&mut to.served, &sibling.id(), keys, &holder)
        .await
        .unwrap();
    let mut conversation = OutboundConversation::start_to_device(
        &sibling.account,
        &holder,
        &fetched.bundle,
        fetched.one_time_prekey.as_ref(),
        clock(),
    )
    .unwrap();
    let records = sibling
        .profile
        .published_records_crypto(&sibling.id())
        .unwrap()
        .unwrap();
    let (identity_doc, device_list) = records.records_to_hand_out().unwrap();
    let sending = SendingDevice::new(
        sibling.profile.device_key_for_test(),
        records.device_list_crypto(),
        identity_doc,
        device_list,
    )
    .unwrap();
    let grant = WriteGrant::new(
        public(),
        MailboxId::new([7; 32]),
        &MailboxWriteKey::generate_for_tests().unwrap(),
        2,
        crate::grant_node::node_for_tests(1),
    );
    let entries = [OutgoingOwnGrant::new(&sibling.id(), &sibling.key(), &grant)];
    conversation
        .seal_from_device(
            &OutgoingPayload::own_grant_batch(&entries),
            SizeClass::IntroQueue,
            &sending,
        )
        .unwrap()
}

#[tokio::test]
async fn only_a_message_of_an_accepted_correspondent_from_the_intro_queue_hands_the_answer() {
    let mut scene = Scene::new().await;
    let alice = scene.alice.remote();
    // A device 2 of Bob's account, both devices listing each other.
    let sibling = peer("bob", 2).await;
    sibling
        .profile
        .keep_created_records(
            &sibling.id(),
            &sibling.identity_doc,
            &sibling.device_list,
            &AccountCreation::for_tests(),
        )
        .unwrap();
    let mut both = DeviceSet::new();
    for device in [&scene.bob, &sibling] {
        both.add(device.account.device_id(), device.key()).unwrap();
    }
    let joint = list_of(&scene.bob, 2, &both);
    for device in [&scene.bob, &sibling] {
        device
            .profile
            .keep_published_records(&device.id(), &device.identity_doc, &joint)
            .unwrap();
    }
    let from_sibling = sibling_blob(&sibling, &mut scene.bob).await;
    let carol = peer("carol", 1).await;
    let from_stranger = carol
        .first_message_to(&mut scene.bob, b"hello from carol")
        .await;
    let mut opens = ProfileOpens::new(
        scene
            .bob
            .profile
            .inbox(clock())
            .reading(&scene.bob.profile.use_for_tests(b"public")),
    );
    let account = &scene.bob.account;

    let opened = opens.open(account, &scene.first, BlobSource::IntroQueue);
    let token = opens.take_replies().answer;
    assert!(opened.is_ok(), "{opened:?}");
    let token = token.expect(
        "the control: an accepted correspondent's message from the intro queue hands the answer",
    );
    assert!(
        token.sender_for_a_test() == &alice,
        "the answer is for the device the message was opened on"
    );
    let sibling_opened = opens.open(account, &from_sibling, BlobSource::IntroQueue);
    let sibling_token = opens.take_replies().answer;
    let stranger_opened = opens.open(account, &from_stranger, BlobSource::IntroQueue);
    let stranger_token = opens.take_replies().answer;

    assert!(
        sibling_opened.is_ok(),
        "the sibling's message opens: {sibling_opened:?}"
    );
    assert!(
        sibling_token.is_none(),
        "a message of an own sibling device hands no answer, from the intro queue either"
    );
    assert!(
        stranger_opened.is_ok(),
        "the stranger's message opens: {stranger_opened:?}"
    );
    assert!(
        stranger_token.is_none(),
        "a stranger's message hands no answer"
    );
}

#[tokio::test]
async fn a_message_of_an_accepted_correspondent_from_the_own_mailbox_hands_no_answer() {
    let mut scene = Scene::new().await;
    let mut opens = ProfileOpens::new(
        scene
            .bob
            .profile
            .inbox(clock())
            .reading(&scene.bob.profile.use_for_tests(b"public")),
    );
    let account = &scene.bob.account;
    opens
        .open(account, &scene.first, BlobSource::IntroQueue)
        .unwrap();
    let control = opens.take_replies().answer;
    let later = {
        let handle = scene.alice.profile.device_account().unwrap();
        let (peer, device_id) = (scene.bob.id(), scene.bob.account.device_id());
        scene
            .alice
            .profile
            .seal_for_device(
                &handle,
                &mut scene.bob.served,
                &peer,
                SdkDeviceId::from_crypto(device_id),
                b"a later message",
                crate::test_network::SENT_MS,
                &scene.alice.profile.use_for_tests(b"public"),
                SdkSizeClass::MailboxPut,
                clock(),
                None,
            )
            .await
            .unwrap()
    };

    let opened = opens.open(account, &later, BlobSource::Mailbox);
    let token = opens.take_replies().answer;

    assert!(
        control.is_some(),
        "the control: the same correspondent's message from the intro queue hands the answer"
    );
    assert!(opened.is_ok(), "{opened:?}");
    assert!(
        token.is_none(),
        "a message of the own mailbox hands no answer"
    );
}

// A session row deleted between the open and the answer, and its control

#[tokio::test]
async fn a_session_row_deleted_between_the_open_and_the_answer_seals_nothing_and_fetches_no_bundle()
{
    let mut control = Scene::new().await;
    let answered = control.poll(|| {}).await;
    let mut scene = Scene::new().await;
    let (alice, handle) = (scene.alice.remote(), scene.bob.other_handle());

    let run = scene
        .poll(move || assert!(delete_session_row(&handle, &alice), "the row was there"))
        .await;

    assert!(
        answered.sealed(),
        "the control: with its row the device is answered (asked {}, row moved {})",
        answered.token_asked,
        answered.row_after != answered.row_when_asked
    );
    assert_eq!(
        answered.bundles_fetched, 0,
        "the control: the answer rides the row, it fetches no bundle"
    );
    assert_eq!(run.token_asked, 1, "the receiver asked for the answer");
    assert!(
        run.row_after.is_none(),
        "no row came back: nothing was sealed"
    );
    assert_eq!(
        run.bundles_fetched, 0,
        "no bundle fetch, no one-time prekey spent"
    );
    assert_eq!((run.puts, run.intros), (0, 0), "nothing was sent");
}

// A revocation committed between the seal and the commit

#[tokio::test]
async fn a_list_that_revokes_the_sender_committed_before_the_seal_commit_drops_the_answer() {
    let mut control = Scene::new().await;
    let answered = control.poll(|| {}).await;
    let mut scene = Scene::new().await;
    let other = scene.bob.other_handle();
    let (id, doc) = (scene.alice.id(), scene.alice.identity_doc.clone());
    let revoking = revoking_list(&scene.alice);
    let rounds = Rc::new(Cell::new(0_usize));
    let _hook = test_hook::set({
        let rounds = Rc::clone(&rounds);
        move || {
            rounds.set(rounds.get() + 1);
            if rounds.get() == 1 {
                other.accept_contact_crypto(&id, &doc, &revoking).unwrap();
            }
        }
    });

    let run = scene.poll(|| {}).await;

    assert!(
        answered.sealed(),
        "the control: without the revocation the device is answered"
    );
    assert!(
        rounds.get() >= 1,
        "the answer was sealed (the hook runs before its commit)"
    );
    assert!(
        run.row_after.is_none(),
        "the revoked key holds no row after the sweep"
    );
    assert_eq!(
        (run.puts, run.intros),
        (0, 0),
        "no blob left for a revoked key"
    );
}

// A removed own device, a verified contact marked changed

#[tokio::test]
async fn a_device_removed_between_the_open_and_the_answer_answers_nothing() {
    let mut control = Scene::new().await;
    let answered = control.poll(|| {}).await;
    let mut scene = Scene::new().await;
    let other = scene.bob.other_handle();
    let (id, seed) = (scene.bob.id(), scene.bob.seed.clone());
    let removing = removing_list(&scene.bob);

    let run = scene
        .poll(move || {
            let account = other.account(&seed).unwrap();
            other
                .observe_received_own_list(&id, account.keys().unwrap(), &removing)
                .unwrap();
        })
        .await;

    assert!(
        answered.sealed(),
        "the control: a device that stands answers"
    );
    assert!(
        matches!(
            scene.bob.profile.refuse_sending_when_removed(),
            Err(SdkError::OwnDeviceRemoved)
        ),
        "the scene removed this device"
    );
    assert_eq!(run.token_asked, 1, "the receiver asked for the answer");
    assert!(
        run.row_after == run.row_when_asked,
        "nothing was sealed on the row"
    );
    assert_eq!(
        (run.puts, run.intros),
        (0, 0),
        "a removed device sends nothing"
    );
    assert_eq!(run.bundles_fetched, 0);
}

/// A scene in which Bob has verified Alice with the number both show.
async fn verified_scene() -> Scene {
    let scene = Scene::new().await;
    let number = SafetyNumber::between(
        scene.bob.account.keys().unwrap(),
        scene.alice.account.keys().unwrap(),
    )
    .unwrap();
    scene
        .bob
        .profile
        .verify_contact_crypto(
            &scene.bob.profile.device_account().unwrap(),
            &scene.alice.id(),
            number.digits(),
        )
        .unwrap();
    scene
}

#[tokio::test]
async fn a_verified_correspondent_marked_changed_between_the_open_and_the_answer_gets_nothing() {
    let mut control = verified_scene().await;
    let answered = control.poll(|| {}).await;
    let mut scene = verified_scene().await;
    let other = scene.bob.other_handle();
    let (id, list) = (scene.alice.id(), scene.alice.device_list.clone());
    let conflicting = conflicting_doc(&scene.alice);

    let run = scene
        .poll(move || {
            let refused = other.accept_contact_crypto(&id, &conflicting, &list);
            assert!(
                refused.is_err(),
                "the identity change is refused and marked"
            );
        })
        .await;

    assert!(
        answered.sealed(),
        "the control: an unmarked, verified correspondent is answered"
    );
    let trust = scene
        .bob
        .profile
        .contact_trust_crypto(&scene.alice.id())
        .unwrap();
    assert!(
        trust.verified() && trust.changed(),
        "the scene marked a verified contact"
    );
    assert_eq!(run.token_asked, 1, "the receiver asked for the answer");
    assert!(
        run.row_after == run.row_when_asked,
        "nothing was sealed on the row"
    );
    assert_eq!(
        (run.puts, run.intros),
        (0, 0),
        "a changed contact gets nothing"
    );
}

// The acknowledgement of a text: queued by the receiver through its directory
// connection

/// Bob's receiver over the production handler and a directory connection,
/// polled once: Alice wrote with a grant of her mailbox, Bob accepted her and
/// keeps that grant, so her text is acknowledged.
#[tokio::test]
async fn the_receiver_queues_the_acknowledgement_of_an_accepted_correspondents_text() {
    let mut scene = Scene::new().await;
    let alice_device = scene.alice.remote();
    scene
        .alice
        .profile
        .create(&SdkNetworkId::from_proto(public()), &SystemClock)
        .unwrap();
    crate::profile::test_mailboxes::register_at_the_test_node(&scene.alice.profile, &public());
    scene
        .alice
        .profile
        .add_correspondent_crypto(&scene.bob.id())
        .unwrap();
    let handle = scene.alice.profile.device_account().unwrap();
    let (peer, device_id) = (scene.bob.id(), scene.bob.account.device_id());
    let text = scene
        .alice
        .profile
        .seal_for_device(
            &handle,
            &mut scene.bob.served,
            &peer,
            SdkDeviceId::from_crypto(device_id),
            b"hello bob, with my grant",
            crate::test_network::SENT_MS,
            &scene.alice.profile.use_for_tests(b"public"),
            SdkSizeClass::MailboxPut,
            clock(),
            None,
        )
        .await
        .unwrap();
    let node = Node::default();
    node.put(BlobSource::Mailbox, text);
    let mailbox = scene
        .bob
        .profile
        .load(&SdkNetworkId::from_proto(public()))
        .unwrap()
        .unwrap();
    let served = std::mem::replace(
        &mut scene.alice.served,
        DirectoryClient::new(MemoryDirectory::default()),
    );
    let mut receiver = Receiver::from_parts(
        &scene.bob.profile,
        Arc::new(scene.bob.profile.device_account().unwrap()),
        OwnConnection(node.clone()),
        Outbound {
            named: NamedConnection(node.clone()),
            sent: Arc::clone(&scene.sent),
        },
        Box::new(ProfileOpens::new(
            scene
                .bob
                .profile
                .inbox(clock())
                .reading(&scene.bob.profile.use_for_tests(b"public")),
        )),
        mailbox,
        scene.bob.profile.linking().clone(),
    )
    .with_clock(clock())
    .with_directory(Box::new(served));

    receiver.poll().await.unwrap();

    assert!(
        scene
            .bob
            .profile
            .held_grant(&alice_device, &public())
            .unwrap()
            .is_some(),
        "the control: Bob keeps Alice's grant, so a Put may reach her"
    );
    let address = pigeon_crypto::session::record::SessionRecordAddress::of(&alice_device).unwrap();
    let copy = scene
        .bob
        .profile
        .queue_head(&address, &OwnMailboxes::unread(b"public"))
        .unwrap()
        .expect("the acknowledgement is queued for Alice's device");
    assert_eq!(
        copy.attempt().kind(),
        pigeon_core::outbox::state::CopyKind::Control
    );
    assert!(
        copy.route()
            == &pigeon_store::outbox::Route::Mailbox {
                network: b"public".to_vec()
            }
    );
}

// The acknowledgements a receiver owes: what settles them and what hands them over

/// A directory connection whose acknowledgements are counted, not queued: nothing is sealed, so
/// every entry that was asked for stays owed.
#[derive(Clone, Default)]
struct CountedAcks(Arc<Mutex<Vec<AccountId>>>);

impl CountedAcks {
    fn asked(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

impl crate::own_recheck::OwnListLearner for CountedAcks {
    fn learn_own_list<'call>(
        &'call mut self,
        _profile: &'call Profile,
        _account: &'call Account,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        Box::pin(ready(Ok(())))
    }
}

impl crate::profile::ReceiverDirectory for CountedAcks {
    fn acks(&mut self) -> Option<&mut dyn crate::profile::AckQueuer> {
        Some(self)
    }
}

impl crate::profile::AckQueuer for CountedAcks {
    fn queue_ack<'call>(
        &'call mut self,
        _profile: &'call Profile,
        _account: &'call crate::device_account::DeviceAccount,
        _clock: &'call Arc<dyn Clock>,
        due: &'call crate::profile::AckDue,
        _used: &'call crate::profile::UseOfNetwork,
    ) -> std::pin::Pin<
        Box<
            dyn Future<Output = Option<pigeon_crypto::session::record::SessionRecordAddress>>
                + 'call,
        >,
    > {
        self.0.lock().unwrap().push(*due.sender().account_id());
        Box::pin(ready(None))
    }
}

/// Bob's receiver over `node`, on the production handler, with `directory` as its class N
/// connection.
fn bobs_receiver<'p>(
    profile: &'p Profile,
    sent: &Arc<Mutex<Sent>>,
    node: &Node,
    directory: Box<dyn crate::profile::ReceiverDirectory + 'p>,
) -> Receiver<'p, OwnConnection, Outbound> {
    let mailbox = profile
        .load(&SdkNetworkId::from_proto(public()))
        .unwrap()
        .unwrap();
    Receiver::from_parts(
        profile,
        Arc::new(profile.device_account().unwrap()),
        OwnConnection(node.clone()),
        Outbound {
            named: NamedConnection(node.clone()),
            sent: Arc::clone(sent),
        },
        Box::new(ProfileOpens::new(
            profile
                .inbox(clock())
                .reading(&profile.use_for_tests(b"public")),
        )),
        mailbox,
        profile.linking().clone(),
    )
    .with_clock(clock())
    .with_directory(directory)
}

/// `alice` seals `text` for `device_id` of the account `peer`, which `served` answers for, by
/// `Put`.
async fn alice_seals(
    alice: &Peer,
    served: &mut DirectoryClient<MemoryDirectory>,
    (peer, device_id): (AccountId, DeviceId),
    text: &[u8],
) -> Vec<u8> {
    let handle = alice.profile.device_account().unwrap();
    alice
        .profile
        .seal_for_device(
            &handle,
            served,
            &peer,
            SdkDeviceId::from_crypto(device_id),
            text,
            crate::test_network::SENT_MS,
            &alice.profile.use_for_tests(b"public"),
            SdkSizeClass::MailboxPut,
            clock(),
            None,
        )
        .await
        .unwrap()
}

fn id_of(number: u8) -> pigeon_core::outbox::MessageId {
    pigeon_core::outbox::MessageId::from_bytes([number; 16])
}

#[tokio::test]
async fn the_grant_a_text_carries_settles_the_acknowledgement_owed_for_an_earlier_one() {
    let mut scene = Scene::new().await;
    let node = Node::default();
    // The first text carries no grant: Alice has no mailbox yet and has not accepted Bob.
    let bob_device = (scene.bob.id(), scene.bob.account.device_id());
    let without = alice_seals(
        &scene.alice,
        &mut scene.bob.served,
        bob_device,
        b"no grant yet",
    )
    .await;
    node.put(BlobSource::Mailbox, without);
    let served = std::mem::replace(
        &mut scene.alice.served,
        DirectoryClient::new(MemoryDirectory::default()),
    );
    let mut receiver = bobs_receiver(&scene.bob.profile, &scene.sent, &node, Box::new(served));
    receiver.poll().await.unwrap();
    assert_eq!(
        scene.bob.profile.owed_acks(None).len(),
        1,
        "no grant is held, so the acknowledgement is owed"
    );

    // The second text carries her grant: the commit that stores it settles what was owed.
    scene
        .alice
        .profile
        .create(&SdkNetworkId::from_proto(public()), &SystemClock)
        .unwrap();
    crate::profile::test_mailboxes::register_at_the_test_node(&scene.alice.profile, &public());
    scene
        .alice
        .profile
        .add_correspondent_crypto(&scene.bob.id())
        .unwrap();
    let with = alice_seals(
        &scene.alice,
        &mut scene.bob.served,
        bob_device,
        b"with a grant",
    )
    .await;
    node.put(BlobSource::Mailbox, with);
    receiver.poll().await.unwrap();

    assert!(
        scene.bob.profile.owed_acks(None).is_empty(),
        "the grant settled the owed acknowledgement"
    );
}

#[tokio::test]
async fn a_drain_settles_what_is_owed_at_its_first_run_and_after_a_copy_that_ended() {
    let scene = Scene::new().await;
    let alice = scene.alice.id();
    let device_id = scene.alice.account.device_id();
    let recorder = CountedAcks::default();
    let mut receiver = bobs_receiver(
        &scene.bob.profile,
        &scene.sent,
        &Node::default(),
        Box::new(recorder.clone()),
    );
    scene
        .bob
        .profile
        .plant_owed_id_for_a_test(&alice, &id_of(1), device_id);

    receiver.settle_owed_after_drain(false).await;
    assert_eq!(recorder.asked(), 1, "the first drain of a receiver settles");
    receiver.settle_owed_after_drain(false).await;
    assert_eq!(
        recorder.asked(),
        1,
        "a drain that ended no copy settles nothing more"
    );
    receiver.settle_owed_after_drain(true).await;
    assert_eq!(
        recorder.asked(),
        2,
        "a drain that ended a copy settles again"
    );
}

#[tokio::test]
async fn the_first_drain_that_ended_a_copy_settles_once_not_twice() {
    let scene = Scene::new().await;
    let recorder = CountedAcks::default();
    let mut receiver = bobs_receiver(
        &scene.bob.profile,
        &scene.sent,
        &Node::default(),
        Box::new(recorder.clone()),
    );
    scene.bob.profile.plant_owed_id_for_a_test(
        &scene.alice.id(),
        &id_of(1),
        scene.alice.account.device_id(),
    );

    receiver.settle_owed_after_drain(true).await;

    assert_eq!(recorder.asked(), 1);
}

#[tokio::test]
async fn the_settle_of_one_account_asks_for_the_entries_of_that_account_only() {
    let scene = Scene::new().await;
    let recorder = CountedAcks::default();
    let mut receiver = bobs_receiver(
        &scene.bob.profile,
        &scene.sent,
        &Node::default(),
        Box::new(recorder.clone()),
    );
    scene.bob.profile.plant_owed_id_for_a_test(
        &scene.alice.id(),
        &id_of(1),
        scene.alice.account.device_id(),
    );

    receiver.settle_owed_acks(Some(&scene.bob.id())).await;
    assert_eq!(recorder.asked(), 0, "nothing is owed to the account named");
    receiver.settle_owed_acks(Some(&scene.alice.id())).await;
    assert_eq!(recorder.asked(), 1);
}

/// A connector that reaches no node: the drains below end before one is asked.
struct Unreachable;

impl crate::port::NodeConnector for Unreachable {
    type Own = OwnConnection;
    type Outbound = Outbound;

    fn connect_own(
        &self,
        _network: &crate::NetworkId,
        _address: &str,
    ) -> impl Future<Output = Result<OwnConnection, TransportError>> + Send {
        ready(Err(TransportError::TimedOut))
    }

    fn connect_outbound(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        _address: &str,
    ) -> impl Future<Output = Result<Outbound, TransportError>> + Send {
        ready(Err(TransportError::TimedOut))
    }
}

crate::scripted::impl_no_directory!(Unreachable);

const CARD_NODE: &str =
    "/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

#[tokio::test]
async fn a_resend_that_ended_no_copy_settles_the_owed_acknowledgements_at_its_first_run_only() {
    let scene = Scene::new().await;
    let recorder = CountedAcks::default();
    let mut receiver = bobs_receiver(
        &scene.bob.profile,
        &scene.sent,
        &Node::default(),
        Box::new(recorder.clone()),
    );
    scene.bob.profile.plant_owed_id_for_a_test(
        &scene.alice.id(),
        &id_of(1),
        scene.alice.account.device_id(),
    );
    let messenger =
        crate::messenger::Messenger::new(Unreachable, &scene.bob.profile, clock()).unwrap();
    let alice = crate::identifiers::AccountId::from_crypto(scene.alice.id());
    let card = crate::contact_card::ContactCard::new(&alice, &[CARD_NODE.to_owned()]).unwrap();
    let network = SdkNetworkId::from_proto(public());

    let first = messenger
        .resend_queued(&mut receiver, &alice, &card, &network)
        .await
        .unwrap();
    assert_eq!((first.sent(), first.failed(), first.dropped()), (0, 0, 0));
    assert_eq!(recorder.asked(), 1, "the first drain settles what is owed");
    messenger
        .resend_queued(&mut receiver, &alice, &card, &network)
        .await
        .unwrap();

    assert_eq!(
        recorder.asked(),
        1,
        "a drain that ended no copy settles nothing more"
    );
}

#[tokio::test]
async fn a_resend_that_ended_a_copy_settles_the_owed_acknowledgements_again() {
    let scene = Scene::new().await;
    let recorder = CountedAcks::default();
    let mut receiver = bobs_receiver(
        &scene.bob.profile,
        &scene.sent,
        &Node::default(),
        Box::new(recorder.clone()),
    );
    let alice = crate::identifiers::AccountId::from_crypto(scene.alice.id());
    let card = crate::contact_card::ContactCard::new(&alice, &[CARD_NODE.to_owned()]).unwrap();
    let network = SdkNetworkId::from_proto(public());
    scene.bob.profile.plant_owed_id_for_a_test(
        &scene.alice.id(),
        &id_of(1),
        scene.alice.account.device_id(),
    );
    let now = crate::messenger::Messenger::new(Unreachable, &scene.bob.profile, clock()).unwrap();
    now.resend_queued(&mut receiver, &alice, &card, &network)
        .await
        .unwrap();
    assert_eq!(recorder.asked(), 1, "the first drain settles what is owed");
    scene
        .bob
        .profile
        .plant_queued_copy_for_tests(&scene.alice.remote(), id_of(2), 0);

    let ended = now
        .resend_queued(&mut receiver, &alice, &card, &network)
        .await
        .unwrap();

    assert_eq!(
        ended.failed(),
        1,
        "the queued copy is older than the age limit"
    );
    assert_eq!(
        recorder.asked(),
        2,
        "a drain that ended a copy settles what is owed again"
    );
}
