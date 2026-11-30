// SPDX-License-Identifier: AGPL-3.0-only
//! The reviewer's counterexamples to the own-device revoke rotation, at its
//! crash points and races (spec section 4.5.7; rows W5, W8 and W9 of section
//! 3.2.1; ADR 0021 sections 2.3 and 2.6): the shapes that the tests of the
//! parent module, of the executor's unit scene and of flow F07 do not try.
//! Each test names its shape and the wrong result it catches:
//!
//! - the app stops after the new key is stored and before a class U node took
//!   it, at two opens in a row: a restart rotates again (a version and a key
//!   per open), or the node stays on the key the revoked device holds;
//! - the app stops after the grant-only messages were handed on and before the
//!   round completed: the resumed round rotates or registers again, or the
//!   correspondent keeps the grant twice;
//! - the inbox of the open registers the mailbox while the rotation runs: the
//!   device stores one write key and the node holds another, so the grants of
//!   the correspondents never work again;
//! - two runs of one open overlap (the run at the open and the tick): the same
//!   split of the stored and the registered key.
//!
//! The node's view is read with a `Put` signed by a write key, as the revoked
//! device would sign it (flow F07, attacker action (a)): the node accepts the
//! key it holds and answers `DENIED` to any other. Everything else is the real
//! product on the real `pigeon-node` binary; the faults are a class U
//! connection that cannot be opened and a grant queue that loses its answer
//! after it delivered.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_platform::clock::SystemClock;
use pigeon_proto::{mailbox_id::MailboxId, mailbox_v1::ErrorCode};
use pigeon_sdk::{
    InboxOutcome, Libp2pConnector, MailboxVault as _, Messenger, NodeRoles,
    error::{SdkError, TransportError},
    messenger::{
        GrantQueue, MIN_RECEIVE_POLL_INTERVAL, PendingStep, RotationGrantDelivery,
        RotationGrantMessage, RoundOutcome, RoundReport,
    },
    port::{DirectoryConnector, NodeConnector, OutboundNode},
};

use super::{
    MESSAGE_WAIT, PAST_EVERY_DEADLINE, Rotating, add_each_others_card, kept_versions, run_outcomes,
};
use crate::grants::Contact;
use crate::support::{self, mailboxes::network, node_process::NodeProcess};

/// The size of the blob a probe puts: one bucket of a mailbox blob.
const BLOB_BYTES: usize = 4096;
/// How many further opens a race may need before no round is due.
const OPENS_TO_SETTLE: usize = 2;

/// How the node answered a probe `Put`.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Accepted,
    Denied,
    Other(String),
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// A `Put` into `mailbox` at `address`, signed with `key`, by a sender that is
/// no profile: what a holder of that key can do at the node.
async fn put_with(address: &str, mailbox: &MailboxId, key: &MailboxWriteKey) -> Answer {
    let sender = support::TestSender::new();
    let mut node = Libp2pConnector.connect_outbound(address).await.unwrap();
    let mut blob = vec![0_u8; BLOB_BYTES];
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        .to_be_bytes();
    blob[..stamp.len()].copy_from_slice(&stamp);
    match node
        .put(mailbox, blob, key, now_ms(), sender.permit().into())
        .await
    {
        Ok(()) => Answer::Accepted,
        Err(TransportError::Rejected(ErrorCode::Denied)) => Answer::Denied,
        Err(other) => Answer::Other(other.to_string()),
    }
}

/// The libp2p connector whose class U connections cannot be opened while
/// `down` is set: the app stops, or its own node is gone, after the new key
/// was stored and before any node took it.
struct OwnNodeDown {
    libp2p: Libp2pConnector,
    down: Arc<AtomicBool>,
}

impl DirectoryConnector for OwnNodeDown {
    type Node = <Libp2pConnector as DirectoryConnector>::Node;

    fn connect_directory(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + Send {
        self.libp2p.connect_directory(address)
    }
}

impl NodeConnector for OwnNodeDown {
    type Own = <Libp2pConnector as NodeConnector>::Own;
    type Outbound = <Libp2pConnector as NodeConnector>::Outbound;

    fn connect_own(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Own, TransportError>> + Send {
        let down = self.down.load(Ordering::SeqCst);
        let connected = self.libp2p.connect_own(address);
        async move {
            if down {
                return Err(TransportError::TimedOut);
            }
            connected.await
        }
    }

    fn connect_outbound(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Outbound, TransportError>> + Send {
        self.libp2p.connect_outbound(address)
    }
}

/// A queue that hands every message on to `inner` and then loses its answer:
/// the app stops after the nodes took the messages and before the round was
/// marked complete.
struct DeliveredThenLost<'queue, Q: GrantQueue> {
    inner: &'queue Q,
}

impl<Q: GrantQueue> GrantQueue for DeliveredThenLost<'_, Q> {
    async fn queue(&self, messages: &[RotationGrantMessage]) -> Result<(), SdkError> {
        self.inner.queue(messages).await?;
        Err(SdkError::Transport(TransportError::TimedOut))
    }
}

/// The node of the test, device `A` with a revoked sibling and a due round,
/// and correspondent `B` holding the grant of version 1 of `A`'s mailbox.
struct Due {
    _node: NodeProcess,
    address: String,
    roles: NodeRoles,
    rotating: Rotating,
    correspondent: Contact,
}

impl Due {
    async fn new() -> Self {
        let (node, address) = NodeProcess::identities_and_mailboxes();
        let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
        let rotating = Rotating::published_at(&address).await;
        let correspondent = Contact::published_at(&address).await;
        Self {
            _node: node,
            address,
            roles,
            rotating,
            correspondent,
        }
    }

    /// The mailbox as this device stores it now: its version and write key.
    fn stored(&self) -> pigeon_store::own_mailboxes::OwnMailbox {
        self.rotating.profile.load(&network()).unwrap().unwrap()
    }

    /// The version this device recorded as taken by the node.
    fn registered(&self) -> Option<u64> {
        self.rotating
            .profile
            .registered_version(&self.stored(), &self.address)
            .unwrap()
    }
}

/// Crash point S1 (after the one transaction that stores
/// version 2 and its key, before any class U node took it), met at two opens
/// in a row: each restart resumes on the stored version and key and makes no
/// further one, and the node keeps version 1 meanwhile. Once a class U node is
/// reachable the same key is registered, the round completes and the grant
/// carries version 2; the node then takes that key and refuses the one the
/// revoked device holds.
#[tokio::test(flavor = "multi_thread")]
async fn a_crash_after_the_new_key_and_before_its_registration_resumes_on_that_key_across_restarts()
{
    let mut due = Due::new().await;
    let down = Arc::new(AtomicBool::new(true));
    let other = Messenger::new(
        Libp2pConnector,
        &due.correspondent.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    let mut other_inbox = other.publish_inbox(&network(), &due.roles).await.unwrap();
    let first = {
        let own = Messenger::new(
            Libp2pConnector,
            &due.rotating.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        let _own_inbox = own.publish_inbox(&network(), &due.roles).await.unwrap();
        add_each_others_card(&own, &other, &due.roles).await;
        due.stored()
    };
    due.rotating.revoke_a_sibling(&due.address).await;
    due.rotating.clock.advance(PAST_EVERY_DEADLINE);
    let mut stored_key = None;
    for open in 0..2 {
        let own = Messenger::new(
            OwnNodeDown {
                libp2p: Libp2pConnector,
                down: Arc::clone(&down),
            },
            &due.rotating.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        assert_eq!(
            run_outcomes(&own, &due.roles).await,
            vec![RoundOutcome::Pending(PendingStep::Registration)],
            "open {open}: no class U node, the round waits"
        );
        drop(own);
        let stored = due.stored();
        assert_eq!(stored.registration_version(), 2, "open {open}: version 2");
        let key = MailboxWriteKey::public_key(stored.write_key()).unwrap();
        assert_eq!(
            *stored_key.get_or_insert(key),
            key,
            "open {open}: the key stored at the crash"
        );
        assert_eq!(due.registered(), None, "open {open}: nothing recorded");
        assert_eq!(
            put_with(&due.address, &first.mailbox_id(), first.write_key()).await,
            Answer::Accepted,
            "open {open}: the node still holds version 1"
        );
        due.rotating = due.rotating.restart();
    }

    let own = Messenger::new(
        Libp2pConnector,
        &due.rotating.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    assert_eq!(
        run_outcomes(&own, &due.roles).await,
        vec![RoundOutcome::Completed]
    );

    let stored = due.stored();
    assert_eq!(stored.registration_version(), 2, "no further version");
    assert_eq!(
        Some(MailboxWriteKey::public_key(stored.write_key()).unwrap()),
        stored_key,
        "the key stored at the crash is the one registered"
    );
    assert_eq!(due.registered(), Some(2));
    assert_eq!(
        put_with(&due.address, &stored.mailbox_id(), stored.write_key()).await,
        Answer::Accepted,
        "the node takes the new key"
    );
    assert_eq!(
        put_with(&due.address, &first.mailbox_id(), first.write_key()).await,
        Answer::Denied,
        "the node refuses the key the revoked device holds"
    );
    let outcome = other_inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await;
    assert!(
        outcome.is_ok_and(|outcome| matches!(outcome, InboxOutcome::Control)),
        "the correspondent reads a grant-only message"
    );
    assert_eq!(
        kept_versions(&due.correspondent.profile, &stored),
        vec![2],
        "the grant carries version 2"
    );
}

/// The crash point after the grant-only messages were handed on and before
/// the round completed: the round is left pending, and the next open resumes
/// it on the version the node took. It signs and registers no further version,
/// sends the messages again (bounded: one per device per open), and the
/// correspondent keeps one grant of version 2, not two.
#[tokio::test(flavor = "multi_thread")]
async fn a_crash_after_the_messages_were_queued_and_before_the_round_completed_signs_no_second_version()
 {
    let mut due = Due::new().await;
    let other = Messenger::new(
        Libp2pConnector,
        &due.correspondent.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    let mut other_inbox = other.publish_inbox(&network(), &due.roles).await.unwrap();
    {
        let own = Messenger::new(
            Libp2pConnector,
            &due.rotating.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        let _own_inbox = own.publish_inbox(&network(), &due.roles).await.unwrap();
        add_each_others_card(&own, &other, &due.roles).await;
        due.rotating.revoke_a_sibling(&due.address).await;
        due.rotating.clock.advance(PAST_EVERY_DEADLINE);
        let delivery = RotationGrantDelivery::new(&own, &due.roles);
        let report = own
            .run_due_rotations(
                &network(),
                &due.roles,
                &DeliveredThenLost { inner: &delivery },
            )
            .await
            .unwrap();
        let outcomes: Vec<RoundOutcome> =
            report.rounds().iter().map(RoundReport::outcome).collect();
        assert_eq!(
            outcomes,
            vec![RoundOutcome::Pending(PendingStep::GrantMessages)],
            "the round was not marked complete"
        );
    }
    let crashed = due.stored();
    assert_eq!(crashed.registration_version(), 2);
    assert_eq!(due.registered(), Some(2), "the node took version 2");
    let read = other_inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await;
    assert!(
        read.is_ok_and(|outcome| matches!(outcome, InboxOutcome::Control)),
        "the message handed on before the crash arrives"
    );
    due.rotating = due.rotating.restart();

    let own = Messenger::new(
        Libp2pConnector,
        &due.rotating.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    assert_eq!(
        run_outcomes(&own, &due.roles).await,
        vec![RoundOutcome::Completed]
    );

    let stored = due.stored();
    assert_eq!(stored.registration_version(), 2, "no second version");
    assert_eq!(
        MailboxWriteKey::public_key(stored.write_key()).unwrap(),
        MailboxWriteKey::public_key(crashed.write_key()).unwrap(),
        "no second key"
    );
    assert_eq!(due.registered(), Some(2));
    assert!(
        due.rotating
            .profile
            .due_rotation_rounds()
            .unwrap()
            .is_empty(),
        "the round is gone"
    );
    let again = other_inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await;
    assert!(
        again.is_ok_and(|outcome| matches!(outcome, InboxOutcome::Control)),
        "the resumed round sends the message again"
    );
    assert_eq!(
        kept_versions(&due.correspondent.profile, &stored),
        vec![2],
        "one grant of version 2"
    );
}

/// Asserts that the device and the node agree after a race: once no round is
/// due (at most [`OPENS_TO_SETTLE`] further opens), the stored mailbox is past
/// version 1 and recorded as taken, the node takes its key, and the node
/// refuses `first`, the key the revoked device holds.
async fn assert_one_key(due: &Due, first: &pigeon_store::own_mailboxes::OwnMailbox) {
    for _ in 0..OPENS_TO_SETTLE {
        if due
            .rotating
            .profile
            .due_rotation_rounds()
            .unwrap()
            .is_empty()
        {
            break;
        }
        let next_open = Messenger::new(
            Libp2pConnector,
            &due.rotating.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        run_outcomes(&next_open, &due.roles).await;
    }
    assert!(
        due.rotating
            .profile
            .due_rotation_rounds()
            .unwrap()
            .is_empty(),
        "no round is due once the race settled"
    );
    let stored = due.stored();
    assert!(stored.registration_version() >= 2, "the mailbox rotated");
    assert_eq!(
        due.registered(),
        Some(stored.registration_version()),
        "the stored version is the one recorded as taken"
    );
    assert_eq!(
        put_with(&due.address, &stored.mailbox_id(), stored.write_key()).await,
        Answer::Accepted,
        "the node takes the stored key"
    );
    assert_eq!(
        put_with(&due.address, &first.mailbox_id(), first.write_key()).await,
        Answer::Denied,
        "the node refuses the key the revoked device holds"
    );
}

/// The inbox of an open registers the mailbox while the rotation of the same
/// open runs (a front end that does not wait for the run at the open, spec
/// section 4.5.7, "When the rotation runs"). Either may fail; neither may
/// leave the device on one write key and the node on another.
#[tokio::test(flavor = "multi_thread")]
async fn an_inbox_opened_while_the_rotation_runs_leaves_the_device_and_the_node_on_one_key() {
    let due = Due::new().await;
    let network = network();
    let first = {
        let own = Messenger::new(
            Libp2pConnector,
            &due.rotating.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        drop(own.publish_inbox(&network, &due.roles).await.unwrap());
        due.stored()
    };
    due.rotating.revoke_a_sibling(&due.address).await;
    due.rotating.clock.advance(PAST_EVERY_DEADLINE);
    {
        let own = Messenger::new(
            Libp2pConnector,
            &due.rotating.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        let delivery = RotationGrantDelivery::new(&own, &due.roles);

        let (inbox, run) = tokio::join!(
            own.publish_inbox(&network, &due.roles),
            own.run_due_rotations(&network, &due.roles, &delivery)
        );

        drop((inbox, run));
    }
    assert_one_key(&due, &first).await;
}

/// Two runs of the rotation of one open overlap (the run at the open and the
/// first tick of the loop beside the work). Either may fail; neither may leave
/// the device on one write key and the node on another.
#[tokio::test(flavor = "multi_thread")]
async fn two_rotation_runs_at_once_leave_the_device_and_the_node_on_one_key() {
    let due = Due::new().await;
    let network = network();
    let first = {
        let own = Messenger::new(
            Libp2pConnector,
            &due.rotating.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        drop(own.publish_inbox(&network, &due.roles).await.unwrap());
        due.stored()
    };
    due.rotating.revoke_a_sibling(&due.address).await;
    due.rotating.clock.advance(PAST_EVERY_DEADLINE);
    {
        let at_open = Messenger::new(
            Libp2pConnector,
            &due.rotating.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        let tick = Messenger::new(
            Libp2pConnector,
            &due.rotating.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        let (at_open_queue, tick_queue) = (
            RotationGrantDelivery::new(&at_open, &due.roles),
            RotationGrantDelivery::new(&tick, &due.roles),
        );

        let (one, two) = tokio::join!(
            at_open.run_due_rotations(&network, &due.roles, &at_open_queue),
            tick.run_due_rotations(&network, &due.roles, &tick_queue)
        );

        drop((one, two));
    }
    assert_one_key(&due, &first).await;
}
