// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device revoke rotation against the real `pigeon-node` binary over
//! TCP on the loopback address (spec section 4.5.7; rows W3, W5 and W8 of
//! section 3.2.1; ADR 0021 section 2.6). Device A of a new account, made the
//! way F01 makes it, and an accepted correspondent B (each added the other's
//! card, as the user does). A sees a list that adds a sibling and then one that
//! revokes it, both published at the node and observed by A, which draws the
//! deadline of the rotation; the wall clock of A's profile then moves past
//! every deadline. One run of the rotation registers version 2 of A's mailbox
//! at the node with a new write key, and B reads, from its intro queue, the
//! grant of that version. A lost answer of the node to that registration is
//! sent again as the same bytes after 60 s (the retry of rows W6 and W7), and
//! resumes at one further version only at the next open (HS1).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::large_futures,
    reason = "the run and the inbox futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::AccountId, device::DeviceId, device_auth::DeviceAuthKey,
    identity_records::device_list::DeviceSet, mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration, mailbox_write_key::MailboxWriteKey,
    registration_id::RegistrationId, write_grant::ReceivedWriteGrant,
};
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_proto::directory::RecordKind;
use pigeon_proto::mailbox_v1::MailboxBlobDigests;
use pigeon_sdk::{
    InboxOutcome, Libp2pConnector, MailboxVault as _, Messenger, NodeRoles, Profile,
    PublishRequest, RotationRetryCause,
    directory::DirectoryClient,
    error::TransportError,
    messenger::{
        MIN_RECEIVE_POLL_INTERVAL, PendingStep, RotationGrantDelivery, RoundOutcome, RoundReport,
    },
    port::{DirectoryConnector, NodeConnector, OwnMailboxNode, SendPermit},
};

use crate::grants::Contact;
use crate::support::{
    self, displayed_seed::confirm_new_identity, mailboxes::network, node_process::NodeProcess,
};

mod crash_points;

const PASSWORD: &str = "rotation run test password";
/// How long B waits for the grant-only message in its intro queue.
const MESSAGE_WAIT: Duration = Duration::from_secs(20);
/// Past every deadline the delay setting can draw (spec section 4.5.7: 48 h
/// at most).
const PAST_EVERY_DEADLINE: Duration = Duration::from_hours(49);

/// Device A: a new account published at `address` the way F01 does, reopened
/// with its password on a wall clock the test moves, with its account keys
/// (from the seed it was shown) to sign the own lists of the test.
struct Rotating {
    profile: Profile,
    account: Account,
    account_id: AccountId,
    clock: ManualClock,
    _directory: tempfile::TempDir,
}

impl Rotating {
    async fn published_at(address: &str) -> Self {
        let (confirmed, texts) = confirm_new_identity();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let identity = confirmed
            .open_profile_in(
                &path,
                PASSWORD.as_bytes(),
                &support::test_cost_environment(),
            )
            .unwrap();
        identity
            .publish(
                &Libp2pConnector,
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![network().as_bytes().to_vec()],
                    one_time_prekeys: 3,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let clock = ManualClock::at_unix_secs(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        );
        let environment = support::test_cost_environment().with_wall_clock(clock.wall_clock());
        let profile = Profile::open_existing_in(&path, PASSWORD.as_bytes(), &environment).unwrap();
        profile.create(&network(), &SystemClock).unwrap();
        let account =
            Account::from_seed_bytes(texts.canonical.as_bytes(), RegistrationId::generate())
                .unwrap();
        let account_id = account.account_id().unwrap();
        Self {
            profile,
            account,
            account_id,
            clock,
            _directory: directory,
        }
    }

    /// Publishes the own list at `version` listing `devices` and lets A observe
    /// it as a node serves it.
    async fn publish_and_observe(&self, address: &str, version: u64, devices: &DeviceSet) {
        let sender = support::TestSender::new();
        let mut directory =
            DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap());
        let list = support::signed_device_list(&self.account, version, devices);
        directory
            .publish_record(RecordKind::DeviceList, list, sender.permit())
            .await
            .unwrap();
        directory
            .fetch_device_list(*self.account_id.as_bytes())
            .await
            .unwrap()
            .observe(
                &self.profile,
                &self.account_id,
                self.account.keys().unwrap(),
            )
            .unwrap();
    }

    /// A sibling is listed and then revoked, both seen by A: the observation
    /// draws the pending mark of the rotation.
    async fn revoke_a_sibling(&self, address: &str) {
        let published = self
            .profile
            .published_records(&self.account_id)
            .unwrap()
            .expect("published records");
        let version = published.device_list().version();
        let mut devices = published.device_list().devices().clone();
        let sibling = DeviceAuthKey::generate_for_tests()
            .unwrap()
            .public_key()
            .unwrap();
        devices.add(DeviceId::new(2).unwrap(), sibling).unwrap();
        self.publish_and_observe(address, version + 1, &devices)
            .await;
        devices.revoke(&sibling).unwrap();
        self.publish_and_observe(address, version + 2, &devices)
            .await;
    }
}

/// Spec section 4.5.7: once the deadline has passed, one run registers version
/// + 1 with a new write key at the class U node and hands each active device of
/// an accepted correspondent the grant of that version, and the round is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_due_rotation_registers_the_next_version_at_a_real_node_and_the_correspondent_keeps_its_grant()
 {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let rotating = Rotating::published_at(&address).await;
    let correspondent = Contact::published_at(&address).await;
    let own = Messenger::new(Libp2pConnector, &rotating.profile, Arc::new(SystemClock)).unwrap();
    let other = Messenger::new(
        Libp2pConnector,
        &correspondent.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    // Both open their inboxes (version 1 of A's mailbox is registered) and add
    // the other's card.
    let _own_inbox = own.publish_inbox(&network(), &roles).await.unwrap();
    let mut other_inbox = other.publish_inbox(&network(), &roles).await.unwrap();
    add_each_others_card(&own, &other, &roles).await;
    rotating.revoke_a_sibling(&address).await;
    let before = rotating.profile.load(&network()).unwrap().unwrap();
    assert_eq!(before.registration_version(), 1);
    let first_key = MailboxWriteKey::public_key(before.write_key()).unwrap();
    rotating.clock.advance(PAST_EVERY_DEADLINE);

    let report = own
        .run_due_rotations(
            &network(),
            &roles,
            &RotationGrantDelivery::new(&own, &roles),
        )
        .await
        .unwrap();

    let outcomes: Vec<RoundOutcome> = report.rounds().iter().map(RoundReport::outcome).collect();
    assert_eq!(outcomes, vec![RoundOutcome::Completed]);
    let after = rotating.profile.load(&network()).unwrap().unwrap();
    assert_eq!(after.registration_version(), 2);
    assert_ne!(
        MailboxWriteKey::public_key(after.write_key()).unwrap(),
        first_key,
        "a new write key"
    );
    assert_eq!(
        rotating
            .profile
            .registered_version(&after, &address)
            .unwrap(),
        Some(2),
        "the node accepted version 2"
    );
    assert!(
        rotating.profile.due_rotation_rounds().unwrap().is_empty(),
        "the round is gone"
    );
    let outcome = other_inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await;
    assert!(
        outcome.is_ok_and(|outcome| matches!(outcome, InboxOutcome::Control)),
        "the correspondent reads a grant-only message"
    );
    let held = correspondent.profile.received_grants().unwrap();
    let kept: Vec<u64> = held
        .iter()
        .filter_map(|entry| entry.received_grant())
        .filter(|grant| *grant.mailbox_id() == after.mailbox_id())
        .map(ReceivedWriteGrant::registration_version)
        .collect();
    assert_eq!(kept, vec![2], "the grant of the new version is kept");
}

/// The libp2p connector with one switch for HS1: while it
/// is set, the next registration reaches the node, the node takes it, and its
/// answer is lost on the way back, as a connection that drops after the
/// request.
struct LosingTheNextAnswer {
    libp2p: Libp2pConnector,
    lose_next: Arc<AtomicBool>,
}

/// A class U connection of [`LosingTheNextAnswer`].
struct LosingOwn {
    libp2p: <Libp2pConnector as NodeConnector>::Own,
    lose_next: Arc<AtomicBool>,
}

impl OwnMailboxNode for LosingOwn {
    fn register(
        &mut self,
        record: &MailboxRegistration,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let lose = self.lose_next.swap(false, Ordering::SeqCst);
        let sent = self.libp2p.register(record, permit);
        async move {
            sent.await?;
            if lose {
                Err(TransportError::TimedOut)
            } else {
                Ok(())
            }
        }
    }

    fn fetch(
        &mut self,
        mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        self.libp2p.fetch(mailbox_key)
    }

    fn confirm(
        &mut self,
        mailbox_key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.libp2p.confirm(mailbox_key, confirm_ts_ms, digests)
    }
}

impl DirectoryConnector for LosingTheNextAnswer {
    type Node = <Libp2pConnector as DirectoryConnector>::Node;

    fn connect_directory(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + Send {
        self.libp2p.connect_directory(address)
    }
}

impl NodeConnector for LosingTheNextAnswer {
    type Own = LosingOwn;
    type Outbound = <Libp2pConnector as NodeConnector>::Outbound;

    fn connect_own(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<LosingOwn, TransportError>> + Send {
        let lose_next = Arc::clone(&self.lose_next);
        let connected = self.libp2p.connect_own(address);
        async move {
            Ok(LosingOwn {
                libp2p: connected.await?,
                lose_next,
            })
        }
    }

    fn connect_outbound(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Outbound, TransportError>> + Send {
        self.libp2p.connect_outbound(address)
    }
}

impl Rotating {
    /// The next start of the application: the profile is closed and opened
    /// again from its file; nothing else survives.
    fn restart(self) -> Self {
        let Self {
            profile,
            account,
            account_id,
            clock,
            _directory: directory,
        } = self;
        drop(profile);
        let environment = support::test_cost_environment().with_wall_clock(clock.wall_clock());
        let profile = Profile::open_existing_in(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            &environment,
        )
        .unwrap();
        Self {
            profile,
            account,
            account_id,
            clock,
            _directory: directory,
        }
    }
}

/// The versions of the grants of `mailbox` that `profile` keeps.
fn kept_versions(profile: &Profile, mailbox: &pigeon_store::own_mailboxes::OwnMailbox) -> Vec<u64> {
    profile
        .received_grants()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.received_grant())
        .filter(|grant| *grant.mailbox_id() == mailbox.mailbox_id())
        .map(ReceivedWriteGrant::registration_version)
        .collect()
}

/// `one` and `two` add the other's card, as the user does: each is then an
/// accepted correspondent of the other.
async fn add_each_others_card<A, B>(
    one: &Messenger<'_, A>,
    two: &Messenger<'_, B>,
    roles: &NodeRoles,
) where
    A: NodeConnector + DirectoryConnector,
    B: NodeConnector + DirectoryConnector,
{
    one.add_contact(&two.contact_card(roles).await.unwrap())
        .await
        .unwrap();
    two.add_contact(&one.contact_card(roles).await.unwrap())
        .await
        .unwrap();
}

/// One run of the rotation of `messenger` into its own delivery: how each round
/// ended.
async fn run_outcomes<C: NodeConnector + DirectoryConnector>(
    messenger: &Messenger<'_, C>,
    roles: &NodeRoles,
) -> Vec<RoundOutcome> {
    let report = messenger
        .run_due_rotations(
            &network(),
            roles,
            &RotationGrantDelivery::new(messenger, roles),
        )
        .await
        .unwrap();
    report.rounds().iter().map(RoundReport::outcome).collect()
}

/// HS1 (spec section 4.5.3; ADR 0021 section 2.3; row W5): the node took
/// version 2 and its answer was lost, so the device did not record it. The
/// next open (a new messenger: the retry of the open that lost the answer, with
/// the bytes it signed, is gone) sends version 2 again with a fresh signature,
/// which the node refuses as other bytes of the held version; the device
/// rotates once, to version 3, and the round completes with the grant of
/// version 3. A restart after that signs nothing more.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_registration_answer_resumes_at_one_further_version_and_a_restart_signs_no_other() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let rotating = Rotating::published_at(&address).await;
    let correspondent = Contact::published_at(&address).await;
    let lose_next = Arc::new(AtomicBool::new(false));
    let connector = LosingTheNextAnswer {
        libp2p: Libp2pConnector,
        lose_next: Arc::clone(&lose_next),
    };
    let own = Messenger::new(connector, &rotating.profile, Arc::new(SystemClock)).unwrap();
    let other = Messenger::new(
        Libp2pConnector,
        &correspondent.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    let own_inbox = own.publish_inbox(&network(), &roles).await.unwrap();
    let mut other_inbox = other.publish_inbox(&network(), &roles).await.unwrap();
    add_each_others_card(&own, &other, &roles).await;
    rotating.revoke_a_sibling(&address).await;
    rotating.clock.advance(PAST_EVERY_DEADLINE);
    let delivery = RotationGrantDelivery::new(&own, &roles);

    lose_next.store(true, Ordering::SeqCst);
    let lost = own
        .run_due_rotations(&network(), &roles, &delivery)
        .await
        .unwrap();

    let outcomes: Vec<RoundOutcome> = lost.rounds().iter().map(RoundReport::outcome).collect();
    assert_eq!(
        outcomes,
        vec![RoundOutcome::Pending(PendingStep::Registration)]
    );
    let unrecorded = rotating.profile.load(&network()).unwrap().unwrap();
    assert_eq!(unrecorded.registration_version(), 2);
    assert_eq!(
        rotating
            .profile
            .registered_version(&unrecorded, &address)
            .unwrap(),
        None,
        "the device did not record what the node took"
    );

    let next_open =
        Messenger::new(Libp2pConnector, &rotating.profile, Arc::new(SystemClock)).unwrap();

    assert_eq!(
        run_outcomes(&next_open, &roles).await,
        vec![RoundOutcome::Completed]
    );
    let after = rotating.profile.load(&network()).unwrap().unwrap();
    assert_eq!(
        after.registration_version(),
        3,
        "one rotation past the refusal"
    );
    assert_ne!(
        MailboxWriteKey::public_key(after.write_key()).unwrap(),
        MailboxWriteKey::public_key(unrecorded.write_key()).unwrap(),
        "version 3 has its own key"
    );
    assert_eq!(
        rotating
            .profile
            .registered_version(&after, &address)
            .unwrap(),
        Some(3)
    );
    let outcome = other_inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await;
    assert!(outcome.is_ok_and(|outcome| matches!(outcome, InboxOutcome::Control)));
    let kept = kept_versions(&correspondent.profile, &after);
    assert_eq!(kept, vec![3], "the grant carries version 3");
    drop((delivery, own_inbox, next_open));
    drop(own);

    let rotating = rotating.restart();
    let own = Messenger::new(Libp2pConnector, &rotating.profile, Arc::new(SystemClock)).unwrap();
    let restarted = own
        .run_due_rotations(
            &network(),
            &roles,
            &RotationGrantDelivery::new(&own, &roles),
        )
        .await
        .unwrap();

    assert!(
        restarted.rounds().is_empty(),
        "no round is due after a restart"
    );
    let stored = rotating.profile.load(&network()).unwrap().unwrap();
    assert_eq!(stored.registration_version(), 3, "no fourth version");
    assert_eq!(
        rotating
            .profile
            .registered_version(&stored, &address)
            .unwrap(),
        Some(3)
    );
}

/// Rows W6 and W7 against the real node: the node took version 2 and its answer
/// was lost. The same open sends the same signed bytes again after 60 s, which
/// the node answers `Ok` as a repeat of the held record: the round completes at
/// version 2, no further version is made, and the grant carries version 2. The
/// retry reads the clock of its messenger, a manual one here, so no test waits
/// 60 seconds.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_registration_answer_is_sent_again_as_the_same_bytes_and_makes_no_further_version() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let rotating = Rotating::published_at(&address).await;
    let correspondent = Contact::published_at(&address).await;
    let lose_next = Arc::new(AtomicBool::new(false));
    let connector = LosingTheNextAnswer {
        libp2p: Libp2pConnector,
        lose_next: Arc::clone(&lose_next),
    };
    let retry_clock = ManualClock::at_unix_secs(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    let own = Messenger::new(connector, &rotating.profile, Arc::new(retry_clock.clone())).unwrap();
    let other = Messenger::new(
        Libp2pConnector,
        &correspondent.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    let own_inbox = own.publish_inbox(&network(), &roles).await.unwrap();
    let mut other_inbox = other.publish_inbox(&network(), &roles).await.unwrap();
    add_each_others_card(&own, &other, &roles).await;
    rotating.revoke_a_sibling(&address).await;
    rotating.clock.advance(PAST_EVERY_DEADLINE);
    let delivery = RotationGrantDelivery::new(&own, &roles);

    lose_next.store(true, Ordering::SeqCst);
    let lost = own
        .run_due_rotations(&network(), &roles, &delivery)
        .await
        .unwrap();

    let outcomes: Vec<RoundOutcome> = lost.rounds().iter().map(RoundReport::outcome).collect();
    assert_eq!(
        outcomes,
        vec![RoundOutcome::Pending(PendingStep::Registration)]
    );
    let status = own.rotation_status();
    assert_eq!(status.len(), 1, "the pending rotation is shown");
    assert_eq!(status[0].cause(), RotationRetryCause::NoAnswer);
    let unrecorded = rotating.profile.load(&network()).unwrap().unwrap();
    assert_eq!(unrecorded.registration_version(), 2);

    retry_clock.advance(Duration::from_secs(60));

    assert_eq!(
        run_outcomes(&own, &roles).await,
        vec![RoundOutcome::Completed]
    );
    assert!(own.rotation_status().is_empty(), "the node accepted it");
    let after = rotating.profile.load(&network()).unwrap().unwrap();
    assert_eq!(
        after.registration_version(),
        2,
        "the same bytes were a repeat for the node: no rotation"
    );
    assert_eq!(
        rotating
            .profile
            .registered_version(&after, &address)
            .unwrap(),
        Some(2)
    );
    let outcome = other_inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await;
    assert!(outcome.is_ok_and(|outcome| matches!(outcome, InboxOutcome::Control)));
    assert_eq!(
        kept_versions(&correspondent.profile, &after),
        vec![2],
        "the grant carries version 2"
    );
    drop((delivery, own_inbox));
}

/// The inbox of the same open registers the mailbox with the record the pending
/// rotation kept for its version (ADR 0021 section 2.3): the node took version
/// 2 and its answer was lost, the open then publishes the inbox, and the node
/// answers the same bytes `Ok` as a repeat. A fresh signature would be other
/// bytes, `DENIED`, and rotate the write key for nothing.
#[tokio::test(flavor = "multi_thread")]
async fn the_inbox_of_an_open_whose_registration_answer_was_lost_sends_the_same_bytes() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let rotating = Rotating::published_at(&address).await;
    let lose_next = Arc::new(AtomicBool::new(false));
    let connector = LosingTheNextAnswer {
        libp2p: Libp2pConnector,
        lose_next: Arc::clone(&lose_next),
    };
    let own = Messenger::new(connector, &rotating.profile, Arc::new(SystemClock)).unwrap();
    let first_inbox = own.publish_inbox(&network(), &roles).await.unwrap();
    rotating.revoke_a_sibling(&address).await;
    rotating.clock.advance(PAST_EVERY_DEADLINE);

    lose_next.store(true, Ordering::SeqCst);
    assert_eq!(
        run_outcomes(&own, &roles).await,
        vec![RoundOutcome::Pending(PendingStep::Registration)]
    );
    let inbox = own.publish_inbox(&network(), &roles).await;

    assert!(inbox.is_ok(), "the node answered the repeat Ok");
    let after = rotating.profile.load(&network()).unwrap().unwrap();
    assert_eq!(after.registration_version(), 2, "no rotation for nothing");
    assert_eq!(
        rotating
            .profile
            .registered_version(&after, &address)
            .unwrap(),
        Some(2)
    );
    assert!(own.rotation_status().is_empty(), "the node accepted it");
    drop((first_inbox, inbox));
}
