// SPDX-License-Identifier: AGPL-3.0-only
//! The grant-only answer to an accepted correspondent's message from the intro
//! queue (spec section 4.5.5, way 2, third bullet; section 4.5.8, "A contact
//! that lost its grant"; state-table rows W10 and G13), against the real `pigeon-node` binary
//! over TCP on the loopback address. Two or more accounts made the way F01
//! makes them (a seed shown and confirmed, a profile with Argon2id at the test
//! cost of ADR 0002 section 2.3, so the module runs outside the `argon2-heavy`
//! group), a messenger over each profile, the real directory, the real intro
//! queue and the real mailbox protocol: the cryptography and the node are the
//! product's own. The connector of a device counts every request it makes
//! (`Recording`) and can make every `Put` fail the way the real node does
//! (`DENIED`, because the write key is not the one the mailbox granted).
//!
//! The answer goes into the intro queue of the sender's device and never by
//! `Put`, even when the answering device holds a grant for it: the grant names
//! no node (ADR 0021 section 2.16). Every case counts both.
//!
//! The scene of most cases: Alice wrote to Bob first, Bob accepted her, so each
//! holds a grant of the other; then Bob's mailbox moves to the next version
//! (spec section 4.5.7), so the grant Alice holds is stale, her `Put` is
//! `DENIED` and she writes through the intro queue (spec section 4.5.8). What
//! Bob's receiver then does with that message is the subject.
//!
//! The gate that decides whether an answer may be sealed is tested apart, in
//! `messenger/receiver/tests/intro_answer.rs`, on real profiles.
//!
//! Cases that need an own sibling device, a deleted session row, a hook between
//! the open and the seal, a removed device or a contact marked changed are not
//! here: they need test seams that sit inside `pigeon-sdk`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_sdk::AccountId;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::support::message;
use crate::support::networks::network;
use crate::support::{
    self,
    displayed_seed::confirm_new_identity,
    log_capture::Capture,
    node_process::NodeProcess,
    recording_connector::{Recording, RecordingDirectory, RecordingOutbound, RecordingOwn},
};
use pigeon_crypto::{
    clock::Clock, log_forms::Watched, mailbox_write_key::MailboxWriteKey,
    mailbox_write_proof::PutSigner,
};
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_sdk::{
    ContactCard, InboxOutcome, Messenger, NodeRoles, Profile, PublishRequest, Receiver,
    error::{IntroSendError, TransportError},
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL, SendReport},
    port::{
        DirectoryConnector, IntroNode, IntroSigner, NodeConnector, OutboundNode, OwnIntroQueue,
        PutPermit, SendPermit,
    },
};

const NETWORK: &[u8] = b"public";
const PASSWORD: &str = "intro answer test password";
/// How long a device waits for a message in its mailbox or intro queue.
const WAIT: Duration = Duration::from_secs(30);

fn roles_of(addresses: &[&str]) -> NodeRoles {
    let owned: Vec<String> = addresses
        .iter()
        .map(|address| (*address).to_owned())
        .collect();
    NodeRoles::choose(&owned).unwrap()
}

// The connector of a device: the recording connector over the real node, with
// the failures a test asks for.

/// What the connector of a device does to the requests that follow.
#[derive(Default)]
struct Script {
    /// Every `Put` carries a write key the mailbox never granted.
    deny_every_put: bool,
    /// No class N directory connection can be opened (a node that does not
    /// answer the directory).
    no_directory: bool,
}

/// The recording connector with a script. Clones share the log and the script.
#[derive(Clone, Default)]
struct Net {
    log: Recording,
    script: Arc<Mutex<Script>>,
}

impl Net {
    fn script(&self) -> std::sync::MutexGuard<'_, Script> {
        self.script.lock().unwrap()
    }

    /// How many requests of kind `what` the device made so far.
    fn count(&self, what: &str) -> usize {
        self.log.addresses_with(what).len()
    }

    /// The requests of the device whose kind is among `kinds`, in order.
    fn requests_of(&self, kinds: &[&str]) -> Vec<&'static str> {
        self.log
            .events()
            .into_iter()
            .map(|event| event.what)
            .filter(|what| kinds.contains(what))
            .collect()
    }
}

impl NodeConnector for Net {
    type Own = RecordingOwn;
    type Outbound = ScriptedOutbound;

    async fn connect_own(
        &self,
        network: &pigeon_sdk::NetworkId,
        address: &str,
    ) -> Result<RecordingOwn, TransportError> {
        self.log.connect_own(network, address).await
    }

    async fn connect_outbound(
        &self,
        entry: pigeon_sdk::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<ScriptedOutbound, TransportError> {
        Ok(ScriptedOutbound {
            inner: self.log.connect_outbound(entry, address).await?,
            script: Arc::clone(&self.script),
        })
    }
}

impl DirectoryConnector for Net {
    type Node = RecordingDirectory;

    async fn connect_directory(
        &self,
        entry: pigeon_sdk::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<RecordingDirectory, TransportError> {
        if self.script().no_directory {
            return Err(TransportError::TimedOut);
        }
        self.log.connect_directory(entry, address).await
    }
}

/// A class N connection that records its requests and fails the `Put`s the
/// script names.
///
/// Stays a hand double: it swaps the write key of a `Put` for a stranger's, so
/// the real node refuses the proof, which no `Faulty` action does (an action
/// never changes the arguments of a call).
struct ScriptedOutbound {
    inner: RecordingOutbound,
    script: Arc<Mutex<Script>>,
}

impl ScriptedOutbound {
    fn denies_this_put(&self) -> bool {
        self.script.lock().unwrap().deny_every_put
    }
}

impl OutboundNode for ScriptedOutbound {
    async fn put(
        &mut self,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        write_key: &dyn PutSigner,
        timestamp_ms: u64,
        permit: PutPermit<'_>,
    ) -> Result<(), TransportError> {
        if self.denies_this_put() {
            // The request reaches the node and is recorded; the node refuses a
            // proof of a key the mailbox never granted, as it refuses a stale
            // grant.
            let stranger = MailboxWriteKey::generate_for_tests().unwrap();
            return self
                .inner
                .put(mailbox, blob, &stranger, timestamp_ms, permit)
                .await;
        }
        self.inner
            .put(mailbox, blob, write_key, timestamp_ms, permit)
            .await
    }
}

impl IntroNode for ScriptedOutbound {
    async fn send_intro(
        &mut self,
        device: &pigeon_crypto::identity_records::device_list::RemoteDevice,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        self.inner.send_intro(device, blob, permit).await
    }

    async fn read_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.inner.read_own_intro(own, signer).await
    }

    async fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        names: &pigeon_proto::mailbox_v1::IntroBlobNames,
        signer: IntroSigner<'_>,
    ) -> Result<(), TransportError> {
        self.inner.confirm_own_intro(own, names, signer).await
    }
}

// The people.

/// One account's first device: its profile on disk, which a test can open
/// again.
struct Party {
    path: PathBuf,
    profile: Option<Profile>,
    account_id: AccountId,
    device: pigeon_sdk::DeviceId,
    _directory: tempfile::TempDir,
}

impl Party {
    /// A new account created and published at `address` the way F01 does, then
    /// reopened with its password alone, with a mailbox in `public`.
    async fn published_at(address: &str) -> Self {
        let (confirmed, _) = confirm_new_identity();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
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
                    networks: vec![NETWORK.to_vec()],
                    one_time_prekeys: 3,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let profile = Self::open(&path);
        let handle = profile.device_account().unwrap();
        let account_id = handle.account_id().unwrap();
        let device = profile.device_id();
        profile
            .create_mailbox_for_test(&network(), &SystemClock)
            .unwrap();
        Self {
            path,
            profile: Some(profile),
            account_id,
            device,
            _directory: directory,
        }
    }

    fn open(path: &std::path::Path) -> Profile {
        Profile::open_existing_in(path, PASSWORD.as_bytes(), &support::test_cost_environment())
            .unwrap()
    }

    fn profile(&self) -> &Profile {
        self.profile.as_ref().expect("the profile is open")
    }

    /// The application ends and starts again: only the profile file survives.
    fn restart(&mut self) {
        drop(self.profile.take());
        self.profile = Some(Self::open(&self.path));
    }

    /// How many write grants this account holds.
    fn grants_held(&self) -> usize {
        self.profile().received_grants_for_test().unwrap().len()
    }

    /// The registration version of the one grant this account holds.
    fn grant_version(&self) -> u64 {
        let grants = self.profile().received_grants_for_test().unwrap();
        let [(_, grant)] = grants.as_slice() else {
            panic!("exactly one grant is held, {} are", grants.len());
        };
        grant.registration_version()
    }
}

/// A device in a test: its messenger, the one receiver of its own mailbox and
/// intro queue, and the card that reaches it.
struct Device<'profile> {
    party: &'profile Party,
    net: Net,
    roles: NodeRoles,
    messenger: Messenger<'profile, Net>,
    inbox: Receiver<'profile, RecordingOwn, ScriptedOutbound>,
    card: ContactCard,
}

impl<'profile> Device<'profile> {
    /// Publishes the inbox of `party` at `roles` and writes its card.
    async fn start(party: &'profile Party, net: &Net, roles: &NodeRoles) -> Self {
        Self::start_on(party, net, roles, Arc::new(SystemClock)).await
    }

    /// As [`Device::start`], on `clock`.
    async fn start_on(
        party: &'profile Party,
        net: &Net,
        roles: &NodeRoles,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let messenger = Messenger::new(net.clone(), party.profile(), clock).unwrap();
        let inbox = messenger.publish_inbox(&network(), roles).await.unwrap();
        let card = messenger
            .contact_card(&pigeon_sdk::NetworkId::public(), roles)
            .await
            .unwrap();
        Self {
            party,
            net: net.clone(),
            roles: roles.clone(),
            messenger,
            inbox,
            card,
        }
    }

    async fn send(&mut self, to: &ContactCard, text: &[u8]) -> SendReport {
        self.messenger
            .send(&mut self.inbox, to, &network(), text)
            .await
            .unwrap()
    }

    async fn accept(&mut self, to: &ContactCard) -> SendReport {
        self.messenger
            .accept(&mut self.inbox, to, &network())
            .await
            .unwrap()
            .into_reply()
            .unwrap()
    }

    /// One poll of the receiver, not waiting.
    async fn poll(&mut self) -> Option<InboxOutcome> {
        self.inbox.poll().await.unwrap()
    }

    /// The next message, skipping control messages.
    async fn next_message(&mut self) -> Vec<u8> {
        loop {
            let outcome = self
                .inbox
                .receive(WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap();
            match outcome {
                InboxOutcome::Control => {}
                other => return message(self.party.profile(), other).to_vec(),
            }
        }
    }

    /// Waits until a control message (a grant-only message) was read.
    async fn next_control(&mut self) {
        loop {
            let outcome = self
                .inbox
                .receive(WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap();
            if matches!(outcome, InboxOutcome::Control) {
                return;
            }
        }
    }

    /// Reads the one grant-only answer Alice sent when she read this device's
    /// accept (W10, once per B1 key): one poll, a control message, confirmed,
    /// and the grant it carries is now held. `split` names Bob's two nodes when
    /// they differ.
    ///
    /// The answer came through the intro queue, so it is intro-source, and this
    /// device answers it once (it cannot tell a topology fall-back from a stale
    /// grant, and the answer is the designed heal): one more intro, at the named
    /// node, none at the own node, and no `Put`, though this device now holds
    /// Alice's grant. One poll of Alice reads that intro-source control message
    /// and she answers nothing: she answered this device in this open already
    /// (B1), and she holds the grant it carries at its version, so no later
    /// open of hers answers it either. The exchange stops.
    async fn drains_alices_answer(&mut self, alice: &mut Device<'_>, split: Option<Split<'_>>) {
        assert_eq!(self.party.grants_held(), 0, "no grant of Alice yet");
        let puts = self.net.count("put");
        let intros = self.net.count("send_intro");
        let intros_at = |net: &Net, node: &str| {
            net.log
                .whats_at(node)
                .iter()
                .filter(|what| **what == "send_intro")
                .count()
        };
        let named_intros = split.map(|split| intros_at(&self.net, split.named_node));
        assert!(
            matches!(self.poll().await, Some(InboxOutcome::Control)),
            "the poll read her grant-only answer"
        );
        self.inbox.confirm_delivered().await.unwrap();
        assert_eq!(self.party.grants_held(), 1, "her answer gave the grant");
        assert_eq!(
            self.net.count("put"),
            puts,
            "no Put, though the grant is held now"
        );
        assert_eq!(
            self.net.count("send_intro"),
            intros + 1,
            "the intro-source control message gets exactly one answer, by intro"
        );
        if let (Some(split), Some(named_intros)) = (split, named_intros) {
            assert_eq!(
                intros_at(&self.net, split.named_node),
                named_intros + 1,
                "that intro went to the named node"
            );
            let class_u = self.net.log.whats_at(split.own_node);
            assert!(
                !class_u.contains(&"put") && !class_u.contains(&"send_intro"),
                "the own node saw no Put or intro: {class_u:?}"
            );
        }
        let alice_puts = alice.net.count("put");
        let alice_intros = alice.net.count("send_intro");
        assert!(
            matches!(alice.poll().await, Some(InboxOutcome::Control)),
            "Alice read his answer in one poll"
        );
        alice.inbox.confirm_delivered().await.unwrap();
        assert_eq!(
            (alice.net.count("put"), alice.net.count("send_intro")),
            (alice_puts, alice_intros),
            "Alice answered this device in this open and holds the grant it carries: the exchange stops"
        );
        assert_eq!(alice.party.grants_held(), 1);
        assert_eq!(alice.party.grant_version(), 1);
    }

    /// The mailbox of this device moves to the next version with a new write
    /// key and is registered there (spec section 4.5.7): every grant held for
    /// the old key is stale. The one receiver stays this device's `inbox` (the
    /// mailbox key, which reads, did not change).
    async fn rotates_its_mailbox(&self) {
        let profile = self.party.profile();
        let mailbox = profile.mailbox_for_test(&network()).unwrap().unwrap();
        profile
            .rotate_mailbox_for_test(&mailbox, &SystemClock)
            .unwrap();
        drop(
            self.messenger
                .publish_inbox(&network(), &self.roles)
                .await
                .unwrap(),
        );
    }
}

/// Bob's two nodes when they differ: `own_node` keeps Bob's mailbox (class U),
/// `named_node` takes his class N requests and is the only node Alice knows.
#[derive(Clone, Copy)]
struct Split<'a> {
    own_node: &'a str,
    named_node: &'a str,
}

/// Alice sent a first message to Bob (through his intro queue: no grant exists
/// yet) and Bob read it.
async fn alice_wrote_first(alice: &mut Device<'_>, bob: &mut Device<'_>) {
    let first = alice.send(&bob.card, b"first").await;
    assert_eq!(first.devices(), &[(bob.party.device, Delivery::Intro)]);
    assert_eq!(bob.next_message().await, b"first");
}

/// Bob accepted Alice: she holds the grant of his mailbox. Bob holds hers only
/// through her W10 answer to his accept (spec section 4.5.8: the grant of her
/// first message was stripped, so his accept went by her intro queue). She
/// answers into his intro queue and never by `Put`, though she holds his grant
/// (ADR 0021 section 2.16); the answer is drained by
/// [`Device::drains_alices_answer`].
async fn bob_accepts(alice: &mut Device<'_>, bob: &mut Device<'_>) {
    let accepted = bob.accept(&alice.card).await;
    assert!(accepted.taken_for_every_device());
    let (puts, intros) = (alice.net.count("put"), alice.net.count("send_intro"));
    alice.next_control().await;
    assert_eq!(alice.party.grants_held(), 1);
    assert_eq!(
        alice.net.count("send_intro") - intros,
        1,
        "Alice answered by Bob's intro queue"
    );
    assert_eq!(alice.net.count("put"), puts, "and not by Put");
}

/// Alice and Bob in the scene of the module documentation, up to the message
/// Alice wrote through the intro queue after Bob rotated: it waits unread in
/// Bob's intro queue, and the log of Bob's connector is empty.
async fn alice_wrote_by_intro_after_bobs_rotation(
    alice: &mut Device<'_>,
    bob: &mut Device<'_>,
    text: &[u8],
    split: Option<Split<'_>>,
) {
    alice_wrote_first(alice, bob).await;
    bob_accepts(alice, bob).await;
    assert_eq!(alice.party.grant_version(), 1);
    bob.drains_alices_answer(alice, split).await;
    bob.rotates_its_mailbox().await;
    let after = alice.send(&bob.card, text).await;
    assert_eq!(
        after.devices(),
        &[(bob.party.device, Delivery::Intro)],
        "her Put was DENIED: the intro path"
    );
    bob.net.log.clear();
}

/// Two accounts published at `address`.
async fn two_parties(address: &str) -> (Party, Party) {
    (
        Party::published_at(address).await,
        Party::published_at(address).await,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_correspondents_intro_message_gets_one_grant_only_answer_that_heals_its_next_put()
 {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = two_parties(&address).await;
    let roles = roles_of(&[&address]);
    let mut alice_device = Device::start(&alice, &Net::default(), &roles).await;
    let mut bob_device = Device::start(&bob, &Net::default(), &roles).await;
    alice_wrote_by_intro_after_bobs_rotation(&mut alice_device, &mut bob_device, b"after", None)
        .await;

    assert_eq!(bob_device.next_message().await, b"after");

    assert_eq!(
        bob_device.net.count("send_intro"),
        1,
        "exactly one grant-only blob goes by the intro queue"
    );
    assert_eq!(
        bob_device.net.count("put"),
        0,
        "no Put, though Bob holds Alice's grant"
    );
    assert_eq!(bob_device.net.count("fetch_bundle"), 0, "no new session");
    alice_device.next_control().await;
    assert_eq!(alice.grants_held(), 1, "G10 rule 5: replaced, not added");
    assert_eq!(alice.grant_version(), 2, "the current version of Bob");
    let healed = alice_device.send(&bob_device.card, b"healed").await;
    assert_eq!(
        healed.devices(),
        &[(bob.device, Delivery::Put)],
        "G13: her next Put is accepted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_message_from_the_own_mailbox_gets_no_answer() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = two_parties(&address).await;
    let roles = roles_of(&[&address]);
    let mut alice_device = Device::start(&alice, &Net::default(), &roles).await;
    let mut bob_device = Device::start(&bob, &Net::default(), &roles).await;
    alice_wrote_first(&mut alice_device, &mut bob_device).await;
    bob_accepts(&mut alice_device, &mut bob_device).await;
    bob_device
        .drains_alices_answer(&mut alice_device, None)
        .await;
    let by_put = alice_device.send(&bob_device.card, b"by put").await;
    assert_eq!(by_put.devices(), &[(bob.device, Delivery::Put)]);
    bob_device.net.log.clear();

    assert_eq!(bob_device.next_message().await, b"by put");

    let asked = bob_device
        .net
        .requests_of(&["put", "send_intro", "fetch_record", "fetch_bundle"]);
    assert!(asked.is_empty(), "a message of the own mailbox: {asked:?}");
    // The control: the message that came through the intro queue is answered.
    bob_device.rotates_its_mailbox().await;
    alice_device.send(&bob_device.card, b"by intro").await;
    bob_device.net.log.clear();
    assert_eq!(bob_device.next_message().await, b"by intro");
    assert_eq!(
        bob_device.net.count("send_intro"),
        1,
        "the control: one answer"
    );
    assert_eq!(bob_device.net.count("put"), 0, "by intro, not by Put");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_strangers_intro_message_gets_no_answer_no_list_fetch_and_no_seal() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = two_parties(&address).await;
    let roles = roles_of(&[&address]);
    let mut alice_device = Device::start(&alice, &Net::default(), &roles).await;
    let mut bob_device = Device::start(&bob, &Net::default(), &roles).await;
    let first = alice_device.send(&bob_device.card, b"a request").await;
    assert_eq!(first.devices(), &[(bob.device, Delivery::Intro)]);
    bob_device.net.log.clear();

    assert_eq!(bob_device.next_message().await, b"a request");

    let asked = bob_device
        .net
        .requests_of(&["put", "send_intro", "fetch_record", "fetch_bundle"]);
    assert!(asked.is_empty(), "a message request: {asked:?}");
    // The control: once Bob accepted her, the same device is answered.
    bob_accepts(&mut alice_device, &mut bob_device).await;
    bob_device
        .drains_alices_answer(&mut alice_device, None)
        .await;
    bob_device.rotates_its_mailbox().await;
    alice_device.send(&bob_device.card, b"after").await;
    bob_device.net.log.clear();
    assert_eq!(bob_device.next_message().await, b"after");
    assert_eq!(
        bob_device.net.count("send_intro"),
        1,
        "the control: one answer"
    );
    assert_eq!(bob_device.net.count("put"), 0, "by intro, not by Put");
}

// The first message of an accepted correspondent's device, on a `0x01`
// record, carries its grant. Alice stands for the device (a newly linked device
// opens on the same kind of record: no session with Bob yet).

/// What Bob's receiver made of Alice's first message when Bob had accepted her
/// before it came: the requests it made in its one poll, and the grants Bob
/// holds afterwards.
struct FirstMessage {
    requests: Vec<&'static str>,
    bob_grants: usize,
}

async fn alices_first_message_reaches_an_accepting_bob(without_directory: bool) -> FirstMessage {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = two_parties(&address).await;
    bob.profile().add_correspondent(&alice.account_id).unwrap();
    let roles = roles_of(&[&address]);
    let (alice_net, bob_net) = (Net::default(), Net::default());
    bob_net.script().no_directory = without_directory;
    let mut alice_device = Device::start(&alice, &alice_net, &roles).await;
    let mut bob_device = Device::start(&bob, &bob_net, &roles).await;
    let first = alice_device.send(&bob_device.card, b"first").await;
    assert_eq!(first.devices(), &[(bob.device, Delivery::Intro)]);
    bob_net.log.clear();

    assert!(bob_device.poll().await.is_some(), "the message opened");

    FirstMessage {
        requests: bob_net.requests_of(&["fetch_record", "fetch_bundle", "put", "send_intro"]),
        bob_grants: bob.grants_held(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_message_on_a_new_record_is_answered_with_one_intro_and_no_put_once_r3_confirmed() {
    let scene = Box::pin(alices_first_message_reaches_an_accepting_bob(false)).await;

    let intros = scene
        .requests
        .iter()
        .filter(|what| **what == "send_intro")
        .count();
    assert_eq!(intros, 1, "the answer is one intro: {:?}", scene.requests);
    assert!(
        !scene.requests.contains(&"put"),
        "no Put with the grant R3 kept: {:?}",
        scene.requests
    );
    assert!(!scene.requests.contains(&"fetch_bundle"), "no new session");
    assert_eq!(scene.bob_grants, 1, "R3 confirmed: Bob kept Alice's grant");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_message_whose_r3_does_not_confirm_seals_nothing() {
    let confirmed = Box::pin(alices_first_message_reaches_an_accepting_bob(false)).await;
    let control_intros = confirmed
        .requests
        .iter()
        .filter(|what| **what == "send_intro");
    assert_eq!(
        control_intros.count(),
        1,
        "the control: with R3 it is answered"
    );

    let unconfirmed = Box::pin(alices_first_message_reaches_an_accepting_bob(true)).await;

    assert_eq!(
        unconfirmed.bob_grants, 0,
        "R3 did not confirm: no grant kept"
    );
    assert!(
        !unconfirmed.requests.contains(&"put") && !unconfirmed.requests.contains(&"send_intro"),
        "nothing sealed on a record R3 did not confirm: {:?}",
        unconfirmed.requests
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_answer_comes_after_the_receive_side_r3_of_the_same_blob_in_the_same_poll() {
    let scene = Box::pin(alices_first_message_reaches_an_accepting_bob(false)).await;

    let first_fetch = scene
        .requests
        .iter()
        .position(|what| *what == "fetch_record");
    let answer = scene.requests.iter().position(|what| *what == "send_intro");

    assert!(answer.is_some(), "the poll answered: {:?}", scene.requests);
    assert!(first_fetch.is_some(), "R3 fetched the list");
    assert!(
        first_fetch < answer,
        "R3 first, then the answer: {:?}",
        scene.requests
    );
    assert!(!scene.requests.contains(&"put"), "{:?}", scene.requests);
}

#[tokio::test(flavor = "multi_thread")]
async fn two_intro_messages_of_one_device_in_one_open_get_one_answer() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = two_parties(&address).await;
    let roles = roles_of(&[&address]);
    let mut alice_device = Device::start(&alice, &Net::default(), &roles).await;
    let mut bob_device = Device::start(&bob, &Net::default(), &roles).await;
    alice_wrote_by_intro_after_bobs_rotation(&mut alice_device, &mut bob_device, b"one", None)
        .await;
    let second = alice_device.send(&bob_device.card, b"two").await;
    assert_eq!(
        second.devices(),
        &[(bob.device, Delivery::Intro)],
        "still stale"
    );

    assert_eq!(bob_device.next_message().await, b"one");
    assert_eq!(bob_device.next_message().await, b"two");

    assert_eq!(
        bob_device.net.count("send_intro"),
        1,
        "one answer for the device"
    );
    assert_eq!(bob_device.net.count("put"), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn when_the_first_delivery_is_refused_by_every_node_the_fan_out_tells_the_device() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = two_parties(&address).await;
    let roles = roles_of(&[&address]);
    let mut alice_device = Device::start(&alice, &Net::default(), &roles).await;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let clock = ManualClock::at_unix_secs(now.unwrap().as_secs());
    let bobs_clock = Arc::new(clock.clone());
    let mut bob_device = Device::start_on(&bob, &Net::default(), &roles, bobs_clock).await;
    alice_wrote_by_intro_after_bobs_rotation(&mut alice_device, &mut bob_device, b"one", None)
        .await;
    alice_device.send(&bob_device.card, b"two").await;
    // The node takes no ticket: no node stored the blob.
    bob_device.net.log.refuse_every_intro();

    assert_eq!(bob_device.next_message().await, b"one");

    assert_eq!(
        bob_device.net.count("send_intro"),
        1,
        "the first answer was tried, and refused"
    );
    bob_device.net.log.pass_intros();
    assert_eq!(bob_device.next_message().await, b"two");
    assert_eq!(
        bob_device.net.count("send_intro"),
        1,
        "written down for the fan-out: no second answer"
    );
    assert_eq!(bob_device.net.count("put"), 0, "never by Put");
    // The run at the open left Alice for the next one, 60 s later. The acknowledgements of the
    // texts go before it, and carry no grant.
    clock.advance(Duration::from_secs(61));
    let (network, roles) = (network(), &bob_device.roles);
    let inbox = &mut bob_device.inbox;
    let messenger = &bob_device.messenger;
    let sent = messenger.resend_queued(inbox, &alice.account_id, &alice_device.card, &network);
    sent.await.unwrap();
    let run = bob_device.messenger.run_due_rotations(&network, roles);
    assert!(run.await.unwrap().rounds().is_empty(), "no new key");
    assert_eq!(bob_device.net.count("send_intro"), 2, "told by the fan-out");
    while alice.grant_version() != 2 {
        alice_device.next_control().await;
    }
    assert_eq!(alice.grant_version(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_rotation_in_the_same_open_the_device_is_answered_again_at_the_new_version() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = two_parties(&address).await;
    let roles = roles_of(&[&address]);
    let mut alice_device = Device::start(&alice, &Net::default(), &roles).await;
    let mut bob_device = Device::start(&bob, &Net::default(), &roles).await;
    alice_wrote_by_intro_after_bobs_rotation(&mut alice_device, &mut bob_device, b"one", None)
        .await;
    assert_eq!(bob_device.next_message().await, b"one");
    assert_eq!(
        bob_device.net.count("send_intro"),
        1,
        "the answer at version 2"
    );
    alice_device.next_control().await;
    assert_eq!(alice.grant_version(), 2);
    bob_device.rotates_its_mailbox().await;
    let stale_again = alice_device.send(&bob_device.card, b"two").await;
    assert_eq!(stale_again.devices(), &[(bob.device, Delivery::Intro)]);
    bob_device.net.log.clear();

    assert_eq!(bob_device.next_message().await, b"two");

    assert_eq!(
        bob_device.net.count("send_intro"),
        1,
        "one more answer, at version 3"
    );
    assert_eq!(bob_device.net.count("put"), 0, "never by Put");
    alice_device.next_control().await;
    assert_eq!(alice.grant_version(), 3);
}

// Two profiles whose grants of each other are refused for good (every
// `Put` of each is `DENIED`, the effect of a held grant that no new grant can
// replace) answer through the intro queue, as every answer goes, so each
// answer is a message the other answers. Without the bound of one answer each
// the exchange never ends.

#[tokio::test(flavor = "multi_thread")]
async fn two_profiles_with_refused_grants_exchange_at_most_one_answer_each_and_it_stops() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = two_parties(&address).await;
    bob.profile().add_correspondent(&alice.account_id).unwrap();
    let roles = roles_of(&[&address]);
    let (alice_net, bob_net) = (Net::default(), Net::default());
    alice_net.script().deny_every_put = true;
    bob_net.script().deny_every_put = true;
    let mut alice_device = Device::start(&alice, &alice_net, &roles).await;
    let mut bob_device = Device::start(&bob, &bob_net, &roles).await;
    alice_device.send(&bob_device.card, b"hello").await;
    alice_net.log.clear();
    bob_net.log.clear();

    for _round in 0..8 {
        bob_device.poll().await;
        alice_device.poll().await;
    }

    assert_eq!(bob_net.count("send_intro"), 1, "Bob answered once");
    assert_eq!(alice_net.count("send_intro"), 1, "Alice answered once");
    for _round in 0..3 {
        bob_device.poll().await;
        alice_device.poll().await;
    }
    assert_eq!(bob_net.count("send_intro"), 1, "the exchange stopped");
    assert_eq!(alice_net.count("send_intro"), 1, "the exchange stopped");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_answer_goes_on_a_class_n_connection_and_the_class_u_node_sees_no_put_or_intro() {
    // Node A keeps Bob's own mailbox (class U); node B takes every class N
    // request of both.
    let (_node_a, own_node) = NodeProcess::busy_identities_and_mailboxes();
    let (_node_b, named_node) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = two_parties(&named_node).await;
    let bob_roles = roles_of(&[&own_node, &named_node]);
    let alice_roles = roles_of(&[&named_node]);
    let mut alice_device = Device::start(&alice, &Net::default(), &alice_roles).await;
    let mut bob_device = Device::start(&bob, &Net::default(), &bob_roles).await;
    alice_wrote_by_intro_after_bobs_rotation(
        &mut alice_device,
        &mut bob_device,
        b"after",
        Some(Split {
            own_node: &own_node,
            named_node: &named_node,
        }),
    )
    .await;

    assert_eq!(bob_device.next_message().await, b"after");

    let class_n = bob_device.net.log.whats_at(&named_node);
    assert!(
        class_n.contains(&"send_intro"),
        "the answer is an intro: {class_n:?}"
    );
    assert!(!class_n.contains(&"put"), "and no Put: {class_n:?}");
    let class_u = bob_device.net.log.whats_at(&own_node);
    assert!(
        class_u
            .iter()
            .all(|what| ["connect_own", "register", "fetch", "confirm"].contains(what)),
        "the class U node saw only class U requests: {class_u:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_answer_with_a_grant_held_is_one_intro_no_put_and_reads_no_own_mailbox() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = two_parties(&address).await;
    let roles = roles_of(&[&address]);
    let mut alice_device = Device::start(&alice, &Net::default(), &roles).await;
    let mut bob_device = Device::start(&bob, &Net::default(), &roles).await;
    alice_wrote_by_intro_after_bobs_rotation(&mut alice_device, &mut bob_device, b"after", None)
        .await;
    assert_eq!(bob.grants_held(), 1, "Bob holds a grant for Alice");

    assert!(
        bob_device.poll().await.is_some(),
        "the poll opened the message"
    );

    assert_eq!(bob_device.net.count("put"), 0, "no Put with the held grant");
    assert_eq!(
        bob_device.net.count("send_intro"),
        1,
        "one ReserveIntro and PutIntro"
    );
    assert_eq!(
        bob_device.net.count("fetch"),
        1,
        "the poll's own read only: the answer reads no own mailbox"
    );
    alice_device.next_control().await;
    assert_eq!(alice.grant_version(), 2, "the intro blob carried the grant");
}

#[tokio::test]
async fn an_answer_the_intro_node_refuses_is_not_an_error_keeps_the_confirm_class_and_logs_no_secret()
 {
    let capture = Capture::install();
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = two_parties(&address).await;
    let roles = roles_of(&[&address]);
    let mut alice_device = Device::start(&alice, &Net::default(), &roles).await;
    let mut bob_device = Device::start(&bob, &Net::default(), &roles).await;
    alice_wrote_by_intro_after_bobs_rotation(&mut alice_device, &mut bob_device, b"after", None)
        .await;
    bob_device.net.log.refuse_every_intro();

    let opened = bob_device.poll().await;

    assert_eq!(
        bob_device.net.count("send_intro"),
        1,
        "the answer was tried, and refused"
    );
    assert_eq!(bob_device.net.count("put"), 0, "never by Put");
    assert!(opened.is_some(), "the poll returns the message, no error");
    let confirmed_before = bob_device.net.count("confirm_intro");
    assert!(bob_device.poll().await.is_none());
    assert_eq!(
        bob_device.net.count("confirm_intro") - confirmed_before,
        1,
        "the blob is confirmed by the next poll, as with no answer"
    );
    let mailbox_of = |party: &Party| {
        party
            .profile()
            .mailbox_for_test(&network())
            .unwrap()
            .unwrap()
            .mailbox_id()
    };
    // `MailboxId` prints four bytes by design (not a leak): the whole mailbox
    // id is watched in bytes, the account ids with their derived `Debug`.
    let (alice_mailbox, bob_mailbox) = (mailbox_of(&alice), mailbox_of(&bob));
    let watched = [
        Watched::bytes("alice's account", alice.account_id.as_bytes()).debug(&alice.account_id),
        Watched::bytes("bob's account", bob.account_id.as_bytes()).debug(&bob.account_id),
        Watched::bytes("alice's mailbox", alice_mailbox.as_bytes()),
        Watched::bytes("bob's mailbox", bob_mailbox.as_bytes()),
        Watched::text("password", PASSWORD),
    ];
    let leaked = capture.leaks(&watched);
    assert!(
        leaked.is_empty(),
        "the log prints an identifier: {leaked:?}"
    );

    // The canaries: the check fires on the account printed the way a `?value`
    // field prints it, in an event, in a span field around a bare event and from
    // another thread.
    let printed_as_a_field = || tracing::warn!(account = ?alice.account_id, "canary");
    capture.clear();
    printed_as_a_field();
    assert_eq!(capture.leaks(&watched).len(), 2, "an event field");
    capture.clear();
    tracing::info_span!("canary", account = ?alice.account_id)
        .in_scope(|| tracing::info!("a bare event"));
    assert_eq!(capture.leaks(&watched).len(), 2, "a span field");
    capture.clear();
    std::thread::spawn(move || tracing::debug!(account = ?alice.account_id, "canary"))
        .join()
        .unwrap();
    assert_eq!(capture.leaks(&watched).len(), 2, "another thread");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answered_blob_served_again_after_a_restart_opens_as_a_replay_and_gets_no_answer() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, mut bob) = (
        Party::published_at(&address).await,
        Party::published_at(&address).await,
    );
    let roles = roles_of(&[&address]);
    let mut alice_device = Device::start(&alice, &Net::default(), &roles).await;
    {
        let mut bob_device = Device::start(&bob, &Net::default(), &roles).await;
        alice_wrote_by_intro_after_bobs_rotation(
            &mut alice_device,
            &mut bob_device,
            b"after",
            None,
        )
        .await;
        assert!(bob_device.poll().await.is_some());
        assert_eq!(
            bob_device.net.count("send_intro"),
            1,
            "the answer, before the restart"
        );
        assert_eq!(bob_device.net.count("put"), 0, "never by Put");
        // No second poll: the node still serves the blob (nothing confirmed it).
    }
    bob.restart();
    let restarted = Net::default();
    let mut bob_device = Device::start(&bob, &restarted, &roles).await;
    restarted.log.clear();

    let reread = bob_device.poll().await;

    assert!(reread.is_none(), "a replay shows nothing");
    let asked = restarted.requests_of(&["put", "send_intro", "fetch_record", "fetch_bundle"]);
    assert!(asked.is_empty(), "a replay is not answered: {asked:?}");
}
